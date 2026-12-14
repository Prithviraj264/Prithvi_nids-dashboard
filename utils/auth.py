"""
User model for Flask-Login, backed by the SQLite 'users' table.
"""

from flask_login import UserMixin
from werkzeug.security import check_password_hash
from utils.db import query


class User(UserMixin):
    def __init__(self, id, username, password_hash, role, **_ignored):
        self.id = id
        self.username = username
        self.password_hash = password_hash
        self.role = role

    def is_admin(self):
        return self.role == "admin"

    @staticmethod
    def get_by_id(user_id):
        row = query("SELECT * FROM users WHERE id = ?", (user_id,), fetch="one")
        return User(**row) if row else None

    @staticmethod
    def get_by_username(username):
        row = query("SELECT * FROM users WHERE username = ?", (username,), fetch="one")
        return User(**row) if row else None

    def verify_password(self, plain_password):
        return check_password_hash(self.password_hash, plain_password)
