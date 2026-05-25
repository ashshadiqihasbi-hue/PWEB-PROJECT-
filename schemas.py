from pydantic import BaseModel


class ProdiCreate(BaseModel):
    id: str
    nama: str
    fakultas: str


class ProdiUpdate(BaseModel):
    nama: str
    fakultas: str


class ProdiResponse(ProdiCreate):
    pass


class FakultasCreate(BaseModel):
    id: str
    nama: str
    dekan: str | None = None


class FakultasUpdate(BaseModel):
    nama: str
    dekan: str | None = None


class FakultasResponse(FakultasCreate):
    pass


class UserAuth(BaseModel):
    username: str
    password: str
