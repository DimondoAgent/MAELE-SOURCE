import os
import mimetypes
mimetypes.add_type('image/webp', '.webp')
import secrets
import uuid
from werkzeug.middleware.proxy_fix import ProxyFix
from urllib.parse import urlparse
from translations import TRANSLATIONS, DEFAULT_LANG

from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_wtf import FlaskForm
from wtforms import StringField, FileField, PasswordField, SubmitField
from wtforms.validators import DataRequired
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_babel import Babel, gettext as _
from flask_wtf.csrf import CSRFProtect
from PIL import Image, ImageOps, UnidentifiedImageError

babel = Babel()

# --- КОНФИГУРАЦИЯ ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = "maele_fashion.db"
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'static/images')

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
csrf = CSRFProtect(app)

# SECRET_KEY берётся ТОЛЬКО из переменной окружения
secret_key = os.environ.get('SECRET_KEY')
if not secret_key:
    raise RuntimeError(
        "SECRET_KEY не задан! Создайте файл .env и задайте SECRET_KEY. "
        "Пример: SECRET_KEY=" + secrets.token_hex(32)
    )
app.config['SECRET_KEY'] = secret_key

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(BASE_DIR, 'data', DB_NAME)
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
app.config['LANGUAGES'] = ['en', 'ru']

# --- БЕЗОПАСНОСТЬ СЕССИЙ ---
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# Secure=True работает только по HTTPS — включается в продакшне через .env
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('FLASK_ENV') == 'production'

# --- РАЗРЕШЁННЫЕ ТИПЫ ФАЙЛОВ ---
ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png', 'webp'}

Image.MAX_IMAGE_PIXELS = 60_000_000

def save_optimized_webp(stream, dest_path, max_size=1600, quality=82):
    stream.seek(0)
    with Image.open(stream) as img:
        img = ImageOps.exif_transpose(img)
        has_alpha = img.mode in ('RGBA', 'LA') or (
            img.mode == 'P' and 'transparency' in img.info
        )
        img = img.convert('RGBA' if has_alpha else 'RGB')
        img.thumbnail((max_size, max_size), Image.Resampling.LANCZOS)
        # Без передачи exif/xmp/gps-данных (GDPR)
        img.save(dest_path, format='WEBP', quality=quality, method=4)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["2000 per day", "500 per hour"],
    storage_uri="memory://"
)


# --- ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ---

def detect_image_ext(stream):
    """Проверяет сигнатуру (magic bytes) JPEG/PNG/WebP и возвращает каноническое расширение."""
    pos = stream.tell()
    header = stream.read(16)
    stream.seek(pos)
    if header.startswith(b'\xff\xd8\xff'):
        return 'jpg'
    if header.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'png'
    if len(header) >= 12 and header[:4] == b'RIFF' and header[8:12] == b'WEBP':
        return 'webp'
    return None


# --- SECURITY HEADERS ---

@app.after_request
def set_security_headers(response):
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    return response


# --- ТРЕКЕР ПЕРЕХОДОВ В TELEGRAM ---
import hashlib
import sqlite3
from datetime import datetime, timedelta, timezone
from sqlalchemy import event, func
from sqlalchemy.engine import Engine

try:
    from zoneinfo import ZoneInfo
    LOCAL_TZ = ZoneInfo('Europe/Rome')
except Exception:
    LOCAL_TZ = timezone(timedelta(hours=1))

TELEGRAM_USERNAME = os.environ.get('TELEGRAM_USERNAME', 'elmirasulova').lstrip('@')
ALLOWED_TG_SOURCES = {'profile', 'privacy', 'gallery', 'index', 'booking', 'services', 'footer', 'direct'}
BOT_UA_MARKERS = (
    'bot', 'spider', 'crawl', 'curl', 'wget', 'python-requests', 'httpx', 'aiohttp',
    'l9scan', 'leakix', 'headless', 'lighthouse', 'preview', 'slurp', 'monitor',
    'uptime', 'facebookexternalhit', 'go-http-client', 'axios', 'node-fetch',
    'java/', 'ruby', 'perl', 'php/', 'libwww', 'scanner', 'zgrab', 'masscan',
)


@event.listens_for(Engine, 'connect')
def _set_sqlite_pragma(dbapi_connection, connection_record):
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute('PRAGMA journal_mode=WAL;')
        except sqlite3.OperationalError:
            pass
        cursor.execute('PRAGMA busy_timeout=5000;')
        cursor.close()


# --- МОДЕЛИ БАЗЫ ДАННЫХ ---

class Gallery(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    brand = db.Column(db.String(100), nullable=False)
    title = db.Column(db.String(100), nullable=False)
    price = db.Column(db.String(50), nullable=True)
    size = db.Column(db.String(50), nullable=True)
    image_filename = db.Column(db.String(100), nullable=False)
    is_sold_out = db.Column(db.Boolean, default=False)


class TelegramClick(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
        index=True,
        nullable=False,
    )
    source = db.Column(db.String(40), nullable=False, default='direct', index=True)
    item_id = db.Column(db.Integer, nullable=True, index=True)
    item_label = db.Column(db.String(140), nullable=True)
    country = db.Column(db.String(8), nullable=True)
    device = db.Column(db.String(16), nullable=True)
    lang = db.Column(db.String(10), nullable=True)
    visitor_hash = db.Column(db.String(32), nullable=False, index=True)


def _is_bot_request(req):
    if req.method != 'GET':
        return True
    purpose = (req.headers.get('Purpose') or '').lower()
    sec_purpose = (req.headers.get('Sec-Purpose') or '').lower()
    if any(k in purpose or k in sec_purpose for k in ('prefetch', 'prerender')):
        return True
    ua = (req.headers.get('User-Agent') or '').strip().lower()
    if not ua:
        return True
    return any(marker in ua for marker in BOT_UA_MARKERS)


def _make_daily_visitor_hash(req, now_local):
    ip = req.remote_addr or ''
    ua = req.headers.get('User-Agent') or ''
    day_key = now_local.strftime('%Y-%m-%d')
    raw = f"{app.config['SECRET_KEY']}:{day_key}:{ip}:{ua}".encode('utf-8')
    return hashlib.sha256(raw).hexdigest()[:24]


def _local_start_utc(days_ago=0):
    now_local = datetime.now(LOCAL_TZ)
    start_local = now_local.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days_ago)
    return start_local.astimezone(timezone.utc).replace(tzinfo=None)


def _build_telegram_stats(recent_limit=20):
    today_utc = _local_start_utc(0)
    d7_utc = _local_start_utc(6)
    d30_utc = _local_start_utc(29)

    def period_counts(since_dt=None):
        q = db.session.query(
            func.count(TelegramClick.id),
            func.count(func.distinct(TelegramClick.visitor_hash)),
        )
        if since_dt is not None:
            q = q.filter(TelegramClick.created_at >= since_dt)
        total, uniq = q.one()
        return {'clicks': total or 0, 'unique': uniq or 0}

    source_rows = (
        db.session.query(
            TelegramClick.source,
            func.count(TelegramClick.id).label('clicks'),
            func.count(func.distinct(TelegramClick.visitor_hash)).label('uniq'),
        )
        .filter(TelegramClick.created_at >= d30_utc)
        .group_by(TelegramClick.source)
        .order_by(func.count(TelegramClick.id).desc())
        .all()
    )

    item_rows = (
        db.session.query(
            TelegramClick.item_label,
            func.count(TelegramClick.id).label('clicks'),
        )
        .filter(TelegramClick.created_at >= d30_utc, TelegramClick.item_label.isnot(None))
        .group_by(TelegramClick.item_label)
        .order_by(func.count(TelegramClick.id).desc())
        .limit(10)
        .all()
    )

    recent_raw = (
        TelegramClick.query
        .order_by(TelegramClick.created_at.desc(), TelegramClick.id.desc())
        .limit(recent_limit)
        .all()
    )
    recent = []
    for row in recent_raw:
        local_dt = row.created_at.replace(tzinfo=timezone.utc).astimezone(LOCAL_TZ)
        recent.append({
            'time': local_dt.strftime('%d.%m %H:%M'),
            'source': row.source,
            'item_label': row.item_label,
            'country': row.country or '—',
            'device': row.device or '—',
            'lang': (row.lang or '—').upper(),
        })

    return {
        'today': period_counts(today_utc),
        'week': period_counts(d7_utc),
        'month': period_counts(d30_utc),
        'total': period_counts(None),
        'sources': [{'source': s, 'clicks': c, 'unique': u} for s, c, u in source_rows],
        'top_items': [{'label': lbl, 'clicks': c} for lbl, c in item_rows],
        'recent': recent,
    }


class Admin(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(Admin, int(user_id))


def get_locale():
    lang = session.get('lang', DEFAULT_LANG)
    return lang if lang in app.config['LANGUAGES'] else DEFAULT_LANG


babel.init_app(app, locale_selector=get_locale)


# --- ФОРМЫ ---

class LoginForm(FlaskForm):
    username = StringField("Логин", validators=[DataRequired()])
    password = PasswordField("Пароль", validators=[DataRequired()])
    submit = SubmitField("Войти")


class GalleryForm(FlaskForm):
    brand = StringField("Бренд", validators=[DataRequired()])
    title = StringField("Название", validators=[DataRequired()])
    price = StringField("Цена")
    size = StringField("Размер")
    image = FileField("Фото", validators=[DataRequired()])
    submit_gallery = SubmitField("Добавить")


# --- МАРШРУТЫ ---

@app.route('/')
def index():
    latest_works = Gallery.query.filter_by(is_sold_out=False).order_by(Gallery.id.desc()).limit(6).all()
    return render_template('index.html', latest_works=latest_works)


@app.route('/gallery')
def gallery():
    all_works = Gallery.query.order_by(Gallery.is_sold_out.asc(), Gallery.id.desc()).all()
    return render_template('gallery.html', works=all_works)


@app.route('/services')
def services():
    return render_template('services.html')


@app.route('/booking')
def booking():
    return render_template('booking.html')


@app.route('/profile')
def profile():
    return render_template('profile.html')


@app.route('/privacy')
def privacy():
    return render_template('privacy.html')


@app.route('/lang/<lang>')
def set_lang(lang):
    if lang in app.config['LANGUAGES']:
        session['lang'] = lang
    next_url = request.args.get('next', '')
    if next_url.startswith('/') and not next_url.startswith('//') and '\\' not in next_url:
        return redirect(next_url)
    ref = request.referrer
    if ref:
        parsed = urlparse(ref)
        if parsed.netloc == request.host and parsed.scheme in ('http', 'https'):
            target = parsed.path or '/'
            if target.startswith('/') and not target.startswith('//'):
                if parsed.query:
                    target += '?' + parsed.query
                return redirect(target)
    return redirect(url_for('index'))


@app.template_filter('format_price')
def format_price(value):
    if not value:
        return ''
    v = str(value).strip()
    if not v:
        return ''
    tokens = ('€', '$', '£', '₽', 'EUR', 'USD', 'GBP', 'RUB', 'CHF')
    if any(tok in v.upper() for tok in tokens):
        return v
    return f"{v} €"


@app.context_processor
def inject_i18n():
    lang = get_locale()
    return dict(
        _=_,
        current_lang=lang,
        t=TRANSLATIONS.get(lang, TRANSLATIONS[DEFAULT_LANG]),
    )


# --- АДМИН ПАНЕЛЬ ---

@app.route('/secret-management-zone-99', methods=['GET', 'POST'])
@login_required
def admin():
    gallery_form = GalleryForm()
    if gallery_form.validate_on_submit():
        file = gallery_form.image.data
        raw_ext = os.path.splitext(file.filename or '')[1].lstrip('.').lower()
        real_ext = detect_image_ext(file.stream)

        if raw_ext not in ALLOWED_EXTENSIONS or real_ext is None:
            flash("Разрешены только изображения: jpg, jpeg, png, webp", "error")
            return redirect(url_for('admin'))

        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
        filename = f"{uuid.uuid4().hex}.webp"
        save_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        try:
            save_optimized_webp(file.stream, save_path)
        except (UnidentifiedImageError, OSError, Image.DecompressionBombError, ValueError):
            if os.path.exists(save_path):
                os.remove(save_path)
            flash("Не удалось обработать изображение. Попробуйте другой файл (JPG, PNG, WebP).", "error")
            return redirect(url_for('admin'))
        new_item = Gallery(
            brand=gallery_form.brand.data,
            title=gallery_form.title.data,
            price=gallery_form.price.data,
            size=gallery_form.size.data,
            image_filename=filename,
            is_sold_out=False
        )
        db.session.add(new_item)
        db.session.commit()
        return redirect(url_for('admin'))

    all_works = Gallery.query.order_by(Gallery.id.desc()).all()
    tg_stats = _build_telegram_stats()
    return render_template('admin.html', gallery_form=gallery_form, works=all_works, tg_stats=tg_stats)


@app.route('/admin/toggle_status/<int:work_id>', methods=['POST'])
@login_required
def toggle_status(work_id):
    item = db.session.get(Gallery, work_id)
    if item:
        item.is_sold_out = not item.is_sold_out
        db.session.commit()
    return redirect(url_for('admin'))


@app.route('/admin/delete_work/<int:work_id>', methods=['POST'])
@login_required
def delete_work(work_id):
    item = db.session.get(Gallery, work_id)
    if item:
        try:
            os.remove(os.path.join(app.config['UPLOAD_FOLDER'], os.path.basename(item.image_filename)))
        except Exception:
            pass
        db.session.delete(item)
        db.session.commit()
    return redirect(url_for('admin'))


@app.route('/go/telegram', methods=['GET'])
@limiter.limit("30 per minute")
def go_telegram():
    src = (request.args.get('src') or 'direct').strip().lower()
    if src not in ALLOWED_TG_SOURCES:
        src = 'other'

    item_id = request.args.get('item', type=int)
    item = db.session.get(Gallery, item_id) if (item_id and item_id > 0) else None
    item_label = f"{item.brand} — {item.title}"[:140] if item else None

    lang = get_locale()
    target_url = f"https://t.me/{TELEGRAM_USERNAME}"

    if not _is_bot_request(request):
        try:
            now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
            now_local = now_utc.replace(tzinfo=timezone.utc).astimezone(LOCAL_TZ)
            visitor_hash = _make_daily_visitor_hash(request, now_local)

            recent_dup = (
                TelegramClick.query
                .filter(
                    TelegramClick.visitor_hash == visitor_hash,
                    TelegramClick.source == src,
                    TelegramClick.item_id == (item.id if item else None),
                    TelegramClick.created_at >= (now_utc - timedelta(seconds=10)),
                )
                .first()
            )
            if recent_dup is None:
                ua_lower = (request.headers.get('User-Agent') or '').lower()
                device = 'Mobile' if any(k in ua_lower for k in ('iphone', 'android', 'mobile', 'ipad', 'ipod')) else 'Desktop'
                raw_country = (request.headers.get('CF-IPCountry') or '').strip().upper()[:2]
                country = raw_country if raw_country and raw_country != 'XX' else None
                db.session.add(TelegramClick(
                    created_at=now_utc,
                    source=src,
                    item_id=item.id if item else None,
                    item_label=item_label,
                    country=country,
                    device=device,
                    lang=lang,
                    visitor_hash=visitor_hash,
                ))
                db.session.commit()
        except Exception:
            db.session.rollback()

    resp = redirect(target_url, code=302)
    resp.headers['X-Robots-Tag'] = 'noindex, nofollow'
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return resp


@app.route('/admin/telegram/reset', methods=['POST'])
@login_required
def reset_telegram_stats():
    TelegramClick.query.delete()
    db.session.commit()
    flash("Статистика переходов в Telegram очищена.", "info")
    return redirect(url_for('admin'))


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def login():
    form = LoginForm()
    if form.validate_on_submit():
        admin = Admin.query.filter_by(username=form.username.data).first()
        if admin and admin.check_password(form.password.data):
            login_user(admin)
            return redirect(url_for('admin'))
        flash("Ошибка входа", "error")
    return render_template('login.html', form=form)


@app.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('index'))


# --- ИНИЦИАЛИЗАЦИЯ БД ---

def init_db():
    """Создаёт таблицы и первого админа из переменных окружения."""
    data_dir = os.path.join(BASE_DIR, 'data')
    os.makedirs(data_dir, exist_ok=True)

    with app.app_context():
        try:
            db.create_all()
        except Exception:
            pass
        if not Admin.query.first():
            admin_user = os.environ.get('ADMIN_USERNAME')
            admin_pass = os.environ.get('ADMIN_PASSWORD')
            if not admin_user or not admin_pass:
                raise RuntimeError(
                    "ADMIN_USERNAME и ADMIN_PASSWORD должны быть заданы в .env при первом запуске!"
                )
            try:
                new_admin = Admin(username=admin_user)
                new_admin.set_password(admin_pass)
                db.session.add(new_admin)
                db.session.commit()
                print(f"[OK] Администратор '{admin_user}' создан.")
            except Exception:
                db.session.rollback()
                print("[OK] Администратор уже существует, пропускаем.")
        else:
            print("[OK] БД уже инициализирована, пропускаем.")


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5001, debug=False)