from sqlalchemy import Column, Integer, String

from database import Base


class Prodi(Base):
    __tablename__ = "prodi"

    id = Column(String(10), primary_key=True, index=True)
    nama = Column(String(100), nullable=False)
    fakultas = Column(String(100), nullable=False)


class Fakultas(Base):
    __tablename__ = "fakultas"

    id = Column(String(10), primary_key=True, index=True)
    nama = Column(String(100), nullable=False)
    dekan = Column(String(100), nullable=True)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    password = Column(String(255), nullable=False)
    role = Column(String(20), default="user", nullable=False)
