from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Boolean
from sqlalchemy.orm import relationship
from app.database.connection import Base

class User(Base):
    """
    SQLAlchemy model representing an authorized DevOps Operator.
    """
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(100), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    is_active = Column(Boolean, default=True)

    # Establishing relationships
    sessions = relationship("LoginSession", back_populates="user", cascade="all, delete-orphan")


class LoginSession(Base):
    """
    SQLAlchemy model representing an active session node authorization.
    This fulfills the requirement of tracking session-based logins in the database.
    """
    __tablename__ = "login_sessions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    session_id = Column(String(255), unique=True, index=True, nullable=False)
    login_ip = Column(String(50), nullable=True)
    user_agent = Column(String(255), nullable=True)
    login_time = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    is_active = Column(Boolean, default=True)

    # Establishing relationships
    user = relationship("User", back_populates="sessions")
