from datetime import datetime, timedelta
from typing import List, Optional
from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
import jwt

SECRET_KEY = "SUPER_SECRET_KEY_FOR_EXAM_SYSTEM"
ALGORITHM = "HS256"

app = FastAPI(title="Online Exam RBAC System")

# Xử lý Bẫy 2: Cấu hình CORS Middleware đúng chuẩn
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://fe-exam.edu.vn", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer(auto_error=False)

# Giả lập Database
DB_EXAMS = {
    1: {"id": 1, "name": "Toán cao cấp", "is_locked": False},
    2: {"id": 2, "name": "Lập trình C/C++", "is_locked": False},
}

DB_RESULTS = [
    {"id": 1, "exam_id": 1, "user_id": "student01", "score": 8.5},
    {"id": 2, "exam_id": 1, "user_id": "student02", "score": 6.0},
    {"id": 3, "exam_id": 2, "user_id": "student01", "score": 9.0},
]

# --- Helper Functions & Dependencies ---


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=30))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)) -> dict:
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Yêu cầu cung cấp Access Token hợp lệ"
        )
    try:
        payload = jwt.decode(credentials.credentials,
                             SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không hợp lệ hoặc đã hết hạn"
        )


class RequireRole:
    def __init__(self, allowed_roles: List[str]):
        self.allowed_roles = allowed_roles

    def __call__(self, user: dict = Depends(get_current_user)) -> dict:
        if user.get("role") not in self.allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bạn không có quyền thực hiện hành động này"
            )
        return user

# Dependency kiểm tra quyền sở hữu dữ liệu (Xử lý Bẫy 4)


def verify_user_ownership(user_id: str, current_user: dict = Depends(get_current_user)) -> dict:
    # Admin có quyền xem mọi kết quả; User chỉ được xem kết quả của chính mình
    if current_user.get("role") != "admin" and current_user.get("sub") != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không có quyền truy cập dữ liệu của thí sinh khác"
        )
    return current_user

# --- Router & Endpoints ---


@app.get("/health")
def health_check():
    return {"status": "healthy"}


@app.get("/exams", dependencies=[Depends(RequireRole(["admin", "user"]))])
def get_all_exams():
    return list(DB_EXAMS.values())


@app.get("/users/{user_id}/results")
def get_user_results(user_id: str, _auth: dict = Depends(verify_user_ownership)):
    results = [r for r in DB_RESULTS if r["user_id"] == user_id]
    return {"user_id": user_id, "results": results}


@app.get("/users/me/results")
def get_my_results(current_user: dict = Depends(RequireRole(["admin", "user"]))):
    user_id = current_user.get("sub")
    results = [r for r in DB_RESULTS if r["user_id"] == user_id]
    return {"user_id": user_id, "results": results}


class ExamCreate(BaseModel):
    name: str


@app.post("/admin/exams", status_code=status.HTTP_201_CREATED, dependencies=[Depends(RequireRole(["admin"]))])
def create_exam(exam: ExamCreate):
    new_id = len(DB_EXAMS) + 1
    new_exam = {"id": new_id, "name": exam.name, "is_locked": False}
    DB_EXAMS[new_id] = new_exam
    return new_exam

# Xử lý Bẫy 1: Dynamic Path Parameter


@app.patch("/admin/exams/{exam_id}/lock", dependencies=[Depends(RequireRole(["admin"]))])
def lock_exam(exam_id: int):
    if exam_id not in DB_EXAMS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy ca thi")
    DB_EXAMS[exam_id]["is_locked"] = True
    return {"message": "Khóa ca thi thành công", "exam": DB_EXAMS[exam_id]}


@app.get("/admin/results", dependencies=[Depends(RequireRole(["admin"]))])
def get_all_results():
    return DB_RESULTS
