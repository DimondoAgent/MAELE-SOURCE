"""
Запусти этот скрипт внутри контейнера:
  docker exec -it -u appuser nails_milano python3 reset_password.py
"""
import getpass
import os
import sys

if not os.environ.get('SECRET_KEY'):
    print("ERROR: SECRET_KEY не задан. Запускай внутри контейнера, где есть .env")
    sys.exit(1)

from app import app, db, Admin

p1 = getpass.getpass("Новый пароль: ")
p2 = getpass.getpass("Повтори пароль: ")
if not p1 or p1 != p2:
    print("Пароли не совпадают или пустые, отмена.")
    sys.exit(1)

with app.app_context():
    admin = Admin.query.first()
    if not admin:
        print("Админ не найден в БД!")
        sys.exit(1)
    admin.set_password(p1)
    db.session.commit()
    print(f"[OK] Пароль для '{admin.username}' успешно изменён.")
