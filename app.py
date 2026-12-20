from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
import sqlite3
import os
import re
import secrets
import uuid
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Секретный ключ: из переменной окружения, для разработки — автогенерация
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

DATABASE = os.environ.get("DATABASE_PATH", "viewly.db")
UPLOAD_FOLDER = "static/videos"
ALLOWED_EXTENSIONS = ["mp4", "webm", "mov"]
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 500 * 1024 * 1024

# Простая проверка почты
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def connect_db():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    return db


def create_db():
    db = connect_db()
    manager = db.cursor()

    manager.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL
    )""")

    manager.execute("""CREATE TABLE IF NOT EXISTS videos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT,
        filename TEXT NOT NULL,
        user_id INTEGER NOT NULL,
        views INTEGER DEFAULT 0
    )""")

    manager.execute("""CREATE TABLE IF NOT EXISTS likes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        video_id INTEGER NOT NULL,
        UNIQUE(user_id, video_id)
    )""")

    manager.execute("""CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        video_id INTEGER NOT NULL,
        comment TEXT NOT NULL
    )""")

    manager.execute("""CREATE TABLE IF NOT EXISTS subscriptions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        channel_id INTEGER NOT NULL,
        UNIQUE(user_id, channel_id)
    )""")

    manager.execute("""CREATE TABLE IF NOT EXISTS history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        video_id INTEGER NOT NULL,
        UNIQUE(user_id, video_id)
    )""")

    db.commit()
    db.close()


# ---------- CSRF ----------

def generate_csrf():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(32)
    return session["_csrf"]


def check_csrf():
    token = request.form.get("_csrf", "")
    if not token or token != session.get("_csrf"):
        abort(400, description="Неверный CSRF-токен. Обнови страницу и попробуй снова.")


app.jinja_env.globals["csrf_token"] = generate_csrf


# ---------- Вспомогательные ----------

def allowed_file(filename):
    if "." not in filename:
        return False
    extension = filename.rsplit(".", 1)[1].lower()
    return extension in ALLOWED_EXTENSIONS


def escape_like(word):
    return word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ---------- Страницы ----------

@app.route("/")
def index():
    db = connect_db()
    videos = db.execute("""
        SELECT videos.*, users.username
        FROM videos
        JOIN users ON videos.user_id = users.id
        ORDER BY videos.id DESC
    """).fetchall()
    db.close()
    return render_template("index.html", videos=videos)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or len(username) > 50:
            flash("Имя пользователя: от 1 до 50 символов.")
            return redirect(url_for("register"))
        if not EMAIL_RE.match(email):
            flash("Некорректный адрес почты.")
            return redirect(url_for("register"))
        if len(password) < 6:
            flash("Пароль должен быть не короче 6 символов.")
            return redirect(url_for("register"))

        db = connect_db()
        old_user = db.execute(
            "SELECT * FROM users WHERE email = ? OR username = ?",
            (email, username)
        ).fetchone()

        if old_user:
            db.close()
            flash("Такая почта или имя пользователя уже заняты.")
            return redirect(url_for("register"))

        db.execute(
            "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
            (username, email, generate_password_hash(password))
        )
        db.commit()
        db.close()
        flash("Аккаунт создан. Теперь войдите.")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        check_csrf()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        db = connect_db()
        user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        db.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("index"))

        flash("Неправильная почта или пароль.")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        check_csrf()
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        video = request.files.get("video")

        if not title or len(title) > 200:
            flash("Название: от 1 до 200 символов.")
            return redirect(url_for("upload"))

        if video and video.filename and allowed_file(video.filename):
            # Уникальное имя, чтобы не перезаписать чужие видео
            original = secure_filename(video.filename)
            filename = f"{uuid.uuid4().hex}_{original}"
            os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
            video.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))

            db = connect_db()
            db.execute(
                "INSERT INTO videos (title, description, filename, user_id) VALUES (?, ?, ?, ?)",
                (title, description, filename, session["user_id"])
            )
            db.commit()
            db.close()
            return redirect(url_for("index"))

        flash("Выбери видео в формате MP4, WEBM или MOV.")

    return render_template("upload.html")


@app.route("/watch/<int:video_id>", methods=["GET", "POST"])
def watch(video_id):
    db = connect_db()
    video = db.execute("""
        SELECT videos.*, users.username, users.id AS channel_id
        FROM videos
        JOIN users ON videos.user_id = users.id
        WHERE videos.id = ?
    """, (video_id,)).fetchone()

    if video is None:
        db.close()
        return "Видео не найдено", 404

    if request.method == "POST":
        check_csrf()
        if "user_id" not in session:
            db.close()
            return redirect(url_for("login"))

        comment = request.form.get("comment", "").strip()
        if comment:
            db.execute(
                "INSERT INTO comments (user_id, video_id, comment) VALUES (?, ?, ?)",
                (session["user_id"], video_id, comment[:2000])
            )
            db.commit()
        db.close()
        # Редирект после POST, чтобы перезагрузка не дублировала комментарий
        return redirect(url_for("watch", video_id=video_id))

    # Просмотр засчитываем только при обычном заходе (GET)
    db.execute("UPDATE videos SET views = views + 1 WHERE id = ?", (video_id,))

    comments = db.execute("""
        SELECT comments.comment, users.username
        FROM comments
        JOIN users ON comments.user_id = users.id
        WHERE comments.video_id = ?
        ORDER BY comments.id DESC
    """, (video_id,)).fetchall()

    liked = False
    subscribed = False
    if "user_id" in session:
        check_like = db.execute(
            "SELECT 1 FROM likes WHERE user_id = ? AND video_id = ?",
            (session["user_id"], video_id)
        ).fetchone()
        if check_like:
            liked = True

        check_sub = db.execute(
            "SELECT 1 FROM subscriptions WHERE user_id = ? AND channel_id = ?",
            (session["user_id"], video["channel_id"])
        ).fetchone()
        if check_sub:
            subscribed = True

        # Одна запись истории на (пользователь, видео): обновляем, а не дублируем
        db.execute("""
            INSERT INTO history (user_id, video_id) VALUES (?, ?)
            ON CONFLICT(user_id, video_id) DO UPDATE SET id = history.id
        """, (session["user_id"], video_id))

    likes = db.execute(
        "SELECT COUNT(*) AS cnt FROM likes WHERE video_id = ?", (video_id,)
    ).fetchone()["cnt"]

    db.commit()
    db.close()

    # После инкремента в БД показываем актуальное значение
    views = video["views"] + 1

    return render_template(
        "watch.html", video=video, comments=comments,
        liked=liked, subscribed=subscribed, likes=likes, views=views
    )


@app.route("/like/<int:video_id>", methods=["POST"])
def like(video_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    check_csrf()

    db = connect_db()
    old_like = db.execute(
        "SELECT 1 FROM likes WHERE user_id = ? AND video_id = ?",
        (session["user_id"], video_id)
    ).fetchone()

    if old_like:
        db.execute(
            "DELETE FROM likes WHERE user_id = ? AND video_id = ?",
            (session["user_id"], video_id)
        )
    else:
        db.execute(
            "INSERT OR IGNORE INTO likes (user_id, video_id) VALUES (?, ?)",
            (session["user_id"], video_id)
        )

    db.commit()
    db.close()
    return redirect(url_for("watch", video_id=video_id))


@app.route("/subscribe/<int:channel_id>", methods=["POST"])
def subscribe(channel_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    check_csrf()

    if session["user_id"] == channel_id:
        return redirect(url_for("channel", user_id=channel_id))

    db = connect_db()
    old_sub = db.execute(
        "SELECT 1 FROM subscriptions WHERE user_id = ? AND channel_id = ?",
        (session["user_id"], channel_id)
    ).fetchone()

    if old_sub:
        db.execute(
            "DELETE FROM subscriptions WHERE user_id = ? AND channel_id = ?",
            (session["user_id"], channel_id)
        )
    else:
        db.execute(
            "INSERT OR IGNORE INTO subscriptions (user_id, channel_id) VALUES (?, ?)",
            (session["user_id"], channel_id)
        )

    db.commit()
    db.close()
    return redirect(url_for("channel", user_id=channel_id))


@app.route("/channel/<int:user_id>")
def channel(user_id):
    db = connect_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    videos = db.execute(
        "SELECT * FROM videos WHERE user_id = ? ORDER BY id DESC", (user_id,)
    ).fetchall()
    count = db.execute(
        "SELECT COUNT(*) AS cnt FROM subscriptions WHERE channel_id = ?", (user_id,)
    ).fetchone()["cnt"]
    db.close()

    if user is None:
        return "Канал не найден", 404

    return render_template("channel.html", channel=user, videos=videos, subscribers=count)


@app.route("/search")
def search():
    word = request.args.get("q", "").strip()
    db = connect_db()
    videos = db.execute("""
        SELECT videos.*, users.username
        FROM videos
        JOIN users ON videos.user_id = users.id
        WHERE videos.title LIKE ? ESCAPE '\\'
        ORDER BY videos.id DESC
    """, (f"%{escape_like(word)}%",)).fetchall()
    db.close()
    return render_template("index.html", videos=videos, search_word=word)


@app.route("/history")
def history():
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = connect_db()
    videos = db.execute("""
        SELECT videos.*, users.username
        FROM history
        JOIN videos ON history.video_id = videos.id
        JOIN users ON videos.user_id = users.id
        WHERE history.user_id = ?
        ORDER BY history.id DESC
    """, (session["user_id"],)).fetchall()
    db.close()
    return render_template("index.html", videos=videos, page_title="История")


@app.route("/my_videos")
def my_videos():
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = connect_db()
    videos = db.execute("""
        SELECT videos.*, users.username
        FROM videos
        JOIN users ON videos.user_id = users.id
        WHERE videos.user_id = ?
        ORDER BY videos.id DESC
    """, (session["user_id"],)).fetchall()
    db.close()
    return render_template("index.html", videos=videos, page_title="Мои видео")


@app.route("/subscriptions")
def subscriptions():
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = connect_db()
    videos = db.execute("""
        SELECT videos.*, users.username
        FROM subscriptions
        JOIN videos ON subscriptions.channel_id = videos.user_id
        JOIN users ON videos.user_id = users.id
        WHERE subscriptions.user_id = ?
        ORDER BY videos.id DESC
    """, (session["user_id"],)).fetchall()
    db.close()
    return render_template("index.html", videos=videos, page_title="Мои подписки")


@app.route("/delete_video/<int:video_id>", methods=["POST"])
def delete_video(video_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    check_csrf()

    db = connect_db()
    video = db.execute(
        "SELECT * FROM videos WHERE id = ? AND user_id = ?",
        (video_id, session["user_id"])
    ).fetchone()

    if video:
        db.execute("DELETE FROM videos WHERE id = ?", (video_id,))
        db.execute("DELETE FROM likes WHERE video_id = ?", (video_id,))
        db.execute("DELETE FROM comments WHERE video_id = ?", (video_id,))
        db.execute("DELETE FROM history WHERE video_id = ?", (video_id,))
        db.commit()

        file_path = os.path.join(app.config["UPLOAD_FOLDER"], video["filename"])
        if os.path.exists(file_path):
            os.remove(file_path)

    db.close()
    return redirect(url_for("my_videos"))


if __name__ == "__main__":
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    create_db()
    debug = os.environ.get("FLASK_ENV") == "development"
    app.run(debug=debug, port=int(os.environ.get("PORT", 5000)))
