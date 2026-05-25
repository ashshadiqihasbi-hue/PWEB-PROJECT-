import datetime
import os
from contextlib import asynccontextmanager
from typing import Generator

import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel
from pwdlib import PasswordHash
from pwdlib.hashers.bcrypt import BcryptHasher
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

import models
from database import SessionLocal, engine
from schemas import FakultasCreate, FakultasUpdate, ProdiCreate, ProdiUpdate, UserAuth


load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY", "fallback_rahasia_default")
REFRESH_SECRET_KEY = os.getenv("REFRESH_SECRET_KEY", "rahasia_refresh")
ALGORITHM = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))
REFRESH_TOKEN_EXPIRE_DAYS = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))
pwd_context = PasswordHash([BcryptHasher()])


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        models.Base.metadata.create_all(bind=engine)
    except Exception as exc:
        print(f"Database belum siap: {exc}")
    yield


app = FastAPI(
    title="Praktikum Web API",
    version="1.0.0",
    lifespan=lifespan,
)


class Mahasiswa(BaseModel):
    nim: str
    nama: str
    jurusan: str
    angkatan: int


db_mahasiswa: list[dict] = []


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def rows_to_dict(rows):
    return [dict(row) for row in rows]


def db_error(exc: SQLAlchemyError) -> HTTPException:
    return HTTPException(
        status_code=500,
        detail=f"Database belum siap atau query gagal: {exc}",
    )


def verify_token(request: Request):
    access_token = request.cookies.get("access_token")
    if not access_token:
        raise HTTPException(
            status_code=403,
            detail="Akses ditolak. Access Token tidak ditemukan.",
        )
    try:
        return jwt.decode(access_token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=401,
            detail="Access Token kedaluwarsa. Silakan gunakan endpoint /refresh.",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Access Token tidak valid.")


@app.get("/")
def read_root():
    return {"message": "Selamat datang di Praktikum FastAPI!"}


@app.get("/mahasiswa/{nim}")
def get_mahasiswa(nim: str):
    return {"nim": nim, "message": f"Ini adalah data mahasiswa dengan NIM {nim}"}


@app.get("/search/")
def search_data(keyword: str, limit: int = 10):
    return {
        "keyword": keyword,
        "limit": limit,
        "message": f"Mencari '{keyword}' dengan batas {limit} hasil",
    }


@app.post("/mahasiswa/")
def tambah_mahasiswa(mhs: Mahasiswa):
    db_mahasiswa.append(mhs.model_dump())
    return {
        "status": "sukses",
        "message": "Data mahasiswa berhasil ditambahkan",
        "data": mhs,
    }


@app.get("/mahasiswa/")
def list_mahasiswa():
    return {"total": len(db_mahasiswa), "data": db_mahasiswa}


@app.post("/register", status_code=201, tags=["Auth"])
def register_user(user_data: UserAuth, db: Session = Depends(get_db)):
    try:
        query_cek = text("SELECT id FROM users WHERE username = :u")
        cek_user = db.execute(query_cek, {"u": user_data.username}).fetchone()

        if cek_user:
            raise HTTPException(status_code=400, detail="Username sudah terdaftar")

        hashed_pw = pwd_context.hash(user_data.password)
        query_insert = text(
            "INSERT INTO users (username, password, role) "
            "VALUES (:u, :p, :r)"
        )
        db.execute(
            query_insert,
            {"u": user_data.username, "p": hashed_pw, "r": "admin"},
        )
        db.commit()
        return {"message": "Registrasi berhasil, silakan login"}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/login", tags=["Auth"])
def login_user(
    user_data: UserAuth,
    response: Response,
    db: Session = Depends(get_db),
):
    query_user = text("SELECT * FROM users WHERE username = :u")
    user = db.execute(query_user, {"u": user_data.username}).mappings().fetchone()

    if not user or not pwd_context.verify(user_data.password, user["password"]):
        raise HTTPException(status_code=401, detail="Username atau password salah")

    now = datetime.datetime.now(datetime.timezone.utc)
    access_payload = {
        "username": user["username"],
        "role": user["role"],
        "exp": now + datetime.timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
    }
    access_token = jwt.encode(access_payload, SECRET_KEY, algorithm=ALGORITHM)

    refresh_payload = {
        "username": user["username"],
        "exp": now + datetime.timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
    }
    refresh_token = jwt.encode(
        refresh_payload,
        REFRESH_SECRET_KEY,
        algorithm=ALGORITHM,
    )

    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        max_age=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        max_age=REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
    )
    return {"message": "Login berhasil, token telah diset."}


@app.post("/refresh", tags=["Auth"])
def refresh_access_token(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    refresh_token = request.cookies.get("refresh_token")
    if not refresh_token:
        raise HTTPException(
            status_code=401,
            detail="Refresh token tidak ditemukan. Silakan login kembali.",
        )

    try:
        payload = jwt.decode(refresh_token, REFRESH_SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("username")

        query_user = text("SELECT * FROM users WHERE username = :u")
        user = db.execute(query_user, {"u": username}).mappings().fetchone()

        if not user:
            raise HTTPException(status_code=401, detail="User tidak ditemukan.")

        new_access_payload = {
            "username": user["username"],
            "role": user["role"],
            "exp": datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
        }
        new_access_token = jwt.encode(
            new_access_payload,
            SECRET_KEY,
            algorithm=ALGORITHM,
        )

        response.set_cookie(
            key="access_token",
            value=new_access_token,
            httponly=True,
            max_age=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        )
        return {"message": "Access token berhasil diperbarui."}
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=401,
            detail="Refresh token kedaluwarsa. Silakan login kembali.",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Refresh token tidak valid.")


@app.get("/profil", tags=["Protected"])
def profil_user(user_info: dict = Depends(verify_token)):
    return {
        "message": "Selamat datang di area rahasia",
        "data_login": user_info,
    }


@app.post("/logout", tags=["Auth"])
def logout_user(response: Response):
    response.delete_cookie("access_token")
    response.delete_cookie("refresh_token")
    return {"message": "Logout berhasil, cookie telah dihapus."}


@app.get("/prodi/", status_code=200, description="Menampilkan data prodi")
def list_prodi(
    db: Session = Depends(get_db),
    user_info: dict = Depends(verify_token),
):
    try:
        query = text("SELECT * FROM prodi")
        data_prodi = rows_to_dict(db.execute(query).mappings().fetchall())
        return {"total": len(data_prodi), "data": data_prodi}
    except SQLAlchemyError as exc:
        raise db_error(exc)


@app.post(
    "/prodi/",
    status_code=201,
    description="Menambahkan data prodi baru ke database",
)
def create_prodi(
    pro: ProdiCreate,
    db: Session = Depends(get_db),
    user_info: dict = Depends(verify_token),
):
    try:
        query = text(
            "INSERT INTO prodi (id, nama, fakultas) "
            "VALUES (:pid, :pnama, :pfakultas)"
        )
        db.execute(
            query,
            {"pid": pro.id, "pnama": pro.nama, "pfakultas": pro.fakultas},
        )
        db.commit()
        return {
            "message": "Data berhasil disimpan",
            "data": {"id": pro.id, "nama": pro.nama, "fakultas": pro.fakultas},
        }
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))


@app.put("/prodi/{prodi_id}", status_code=200, description="Memperbarui data prodi")
def update_prodi(
    prodi_id: str,
    pro: ProdiUpdate,
    db: Session = Depends(get_db),
    user_info: dict = Depends(verify_token),
):
    try:
        query = text(
            "UPDATE prodi SET nama=:pnama, fakultas=:pfakultas WHERE id=:pid"
        )
        result = db.execute(
            query,
            {"pid": prodi_id, "pnama": pro.nama, "pfakultas": pro.fakultas},
        )
        if result.rowcount == 0:
            db.rollback()
            raise HTTPException(status_code=404, detail="Prodi tidak ditemukan")
        db.commit()
        return {
            "message": "Data berhasil diperbarui",
            "data": {"id": prodi_id, "nama": pro.nama, "fakultas": pro.fakultas},
        }
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/prodi/{prodi_id}", status_code=200, description="Menghapus data prodi")
def delete_prodi(
    prodi_id: str,
    db: Session = Depends(get_db),
    user_info: dict = Depends(verify_token),
):
    try:
        query = text("DELETE FROM prodi WHERE id=:pid")
        result = db.execute(query, {"pid": prodi_id})
        if result.rowcount == 0:
            db.rollback()
            raise HTTPException(status_code=404, detail="Prodi tidak ditemukan")
        db.commit()
        return {"message": f"Data dengan ID {prodi_id} berhasil dihapus"}
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/fakultas/", status_code=200, description="Menampilkan data fakultas")
def list_fakultas(
    db: Session = Depends(get_db),
    user_info: dict = Depends(verify_token),
):
    try:
        query = text("SELECT * FROM fakultas")
        data_fakultas = rows_to_dict(db.execute(query).mappings().fetchall())
        return {"total": len(data_fakultas), "data": data_fakultas}
    except SQLAlchemyError as exc:
        raise db_error(exc)


@app.get(
    "/fakultas/{id}",
    status_code=200,
    description="Menampilkan detail fakultas",
)
def detail_fakultas(
    id: str,
    db: Session = Depends(get_db),
    user_info: dict = Depends(verify_token),
):
    try:
        query = text("SELECT * FROM fakultas WHERE id=:fid")
        row = db.execute(query, {"fid": id}).mappings().fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Fakultas tidak ditemukan")
        return {"data": dict(row)}
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        raise db_error(exc)


@app.post(
    "/fakultas/",
    status_code=201,
    description="Menambahkan data fakultas baru ke database",
)
def create_fakultas(
    fak: FakultasCreate,
    db: Session = Depends(get_db),
    user_info: dict = Depends(verify_token),
):
    try:
        query = text(
            "INSERT INTO fakultas (id, nama, dekan) "
            "VALUES (:fid, :fnama, :fdekan)"
        )
        db.execute(
            query,
            {"fid": fak.id, "fnama": fak.nama, "fdekan": fak.dekan},
        )
        db.commit()
        return {
            "message": "Data berhasil disimpan",
            "data": {"id": fak.id, "nama": fak.nama, "dekan": fak.dekan},
        }
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))


@app.put(
    "/fakultas/{id}",
    status_code=200,
    description="Memperbarui data fakultas",
)
def update_fakultas(
    id: str,
    fak: FakultasUpdate,
    db: Session = Depends(get_db),
    user_info: dict = Depends(verify_token),
):
    try:
        query = text("UPDATE fakultas SET nama=:fnama, dekan=:fdekan WHERE id=:fid")
        result = db.execute(
            query,
            {"fid": id, "fnama": fak.nama, "fdekan": fak.dekan},
        )
        if result.rowcount == 0:
            db.rollback()
            raise HTTPException(status_code=404, detail="Fakultas tidak ditemukan")
        db.commit()
        return {
            "message": "Data berhasil diperbarui",
            "data": {"id": id, "nama": fak.nama, "dekan": fak.dekan},
        }
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete(
    "/fakultas/{id}",
    status_code=200,
    description="Menghapus data fakultas",
)
def delete_fakultas(
    id: str,
    db: Session = Depends(get_db),
    user_info: dict = Depends(verify_token),
):
    try:
        query = text("DELETE FROM fakultas WHERE id=:fid")
        result = db.execute(query, {"fid": id})
        if result.rowcount == 0:
            db.rollback()
            raise HTTPException(status_code=404, detail="Fakultas tidak ditemukan")
        db.commit()
        return {"message": f"Data dengan ID {id} berhasil dihapus"}
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
