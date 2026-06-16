"""
main.py
=======
FastAPI application entry point for the Password Leak Checker.

Architecture:
    - API routes are registered first (take priority over static file serving).
    - The ``frontend/`` directory is mounted at root ``"/"`` so the browser can
      load ``index.html``, ``style.css``, and ``script.js`` directly.
    - Database initialisation runs in the FastAPI lifespan context.

API Endpoints:
    POST /api/check-password    — Leak check + strength evaluation + recommendations
    GET  /api/generate-password — Secure password generation

Security Contract:
    - Passwords are NEVER stored, logged, or persisted at any layer.
    - Only SHA-256 hashes touch the database.
    - All user input is validated by Pydantic before reaching business logic.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncGenerator, List

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from . import database
from .generator import generate_password as _generate_password
from .password_checker import check_leak
from .recommendations import get_recommendations
from .strength_checker import evaluate_strength

# ---------------------------------------------------------------------------
# Logging — passwords must NEVER appear in log output
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
FRONTEND_DIR: Path = Path(__file__).parent.parent / "frontend"


# ---------------------------------------------------------------------------
# Lifespan (startup / shutdown)
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Initialise the database on startup; run clean-up on shutdown."""
    logger.info("Password Leak Checker API starting up…")
    try:
        database.initialize_database()
    except Exception as exc:
        logger.critical("Failed to initialise database: %s", exc)
        raise
    logger.info("API ready.")
    yield
    logger.info("Password Leak Checker API shutting down.")


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------
app = FastAPI(
    title="Password Leak Checker API",
    description=(
        "Cybersecurity API for checking password leaks, evaluating strength, "
        "generating secure passwords, and providing security recommendations."
    ),
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

# CORS — permissive for local development; restrict ``allow_origins`` in production
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------

class CheckPasswordRequest(BaseModel):
    """Validated request body for POST /api/check-password."""

    password: str = Field(
        ...,
        min_length=1,
        max_length=256,
        description="The password to evaluate. It is hashed server-side and never stored.",
    )

    @field_validator("password")
    @classmethod
    def must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Password must not be empty or contain only whitespace.")
        return value


class StrengthCriteriaResponse(BaseModel):
    """Per-criterion pass/fail flags returned to the client."""

    length_8:  bool = Field(..., description="Password is at least 8 characters long.")
    length_12: bool = Field(..., description="Password is at least 12 characters long.")
    uppercase: bool = Field(..., description="Contains uppercase letters (A–Z).")
    lowercase: bool = Field(..., description="Contains lowercase letters (a–z).")
    numbers:   bool = Field(..., description="Contains digit characters (0–9).")
    special:   bool = Field(..., description="Contains special/punctuation characters.")


class CheckPasswordResponse(BaseModel):
    """Full analysis result returned by POST /api/check-password."""

    leak_status:       str                     = Field(..., description='"found" or "not_found"')
    strength:          str                     = Field(..., description='"weak", "medium", "strong", or "very_strong"')
    strength_criteria: StrengthCriteriaResponse
    score:             int                     = Field(..., ge=0, le=100, description="Overall security score 0–100.")
    recommendations:   List[str]               = Field(..., description="Ordered list of security recommendations.")


class GeneratePasswordResponse(BaseModel):
    """Response body for GET /api/generate-password."""

    generated_password: str = Field(..., description="Cryptographically secure generated password.")


class ErrorResponse(BaseModel):
    """Standardised error response envelope."""

    detail: str


# ---------------------------------------------------------------------------
# API Routes
# ---------------------------------------------------------------------------

@app.post(
    "/api/check-password",
    response_model=CheckPasswordResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid input"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
    summary="Check password for leaks and evaluate strength",
    tags=["Password Security"],
)
async def check_password(request: CheckPasswordRequest) -> CheckPasswordResponse:
    """
    Analyse a password for security issues.

    Steps performed (server-side):
    1. SHA-256 hash the password.
    2. Look up the hash in the leaked-passwords database.
    3. Evaluate strength across six criteria.
    4. Calculate overall security score (0–100).
    5. Return contextual security recommendations.

    The plain-text password is **never** stored or logged.
    """
    try:
        password = request.password

        # ── Step 1 & 2: Leak check ──────────────────────────────────────
        is_leaked   = check_leak(password)
        leak_status = "found" if is_leaked else "not_found"

        # ── Step 3: Strength evaluation ─────────────────────────────────
        strength_result = evaluate_strength(password)
        level           = strength_result["level"]
        score_base      = strength_result["score_base"]

        # ── Step 4: Security score ───────────────────────────────────────
        # Leaked passwords incur a 50-point penalty; floored at 0.
        score = max(0, score_base - (50 if is_leaked else 0))

        # ── Step 5: Recommendations ──────────────────────────────────────
        recommendations = get_recommendations(level, is_leaked)

        logger.info(
            "Check complete | leak=%s | strength=%s | score=%d",
            leak_status, level, score,
        )

        return CheckPasswordResponse(
            leak_status=leak_status,
            strength=level,
            strength_criteria=StrengthCriteriaResponse(**strength_result["criteria"]),
            score=score,
            recommendations=recommendations,
        )

    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Unexpected error in check_password: %s", exc, exc_info=True)
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred while processing your request.",
        )


@app.get(
    "/api/generate-password",
    response_model=GeneratePasswordResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid length parameter"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
    summary="Generate a cryptographically secure random password",
    tags=["Password Security"],
)
async def generate_password(
    length: int = Query(
        default=16,
        ge=12,
        le=128,
        description="Desired password length (12–128 characters).",
    ),
) -> GeneratePasswordResponse:
    """
    Generate a cryptographically secure random password.

    Uses Python's ``secrets`` module (OS-level CSPRNG).
    The result always contains uppercase, lowercase, digit, and special characters.
    """
    try:
        password = _generate_password(length)
        return GeneratePasswordResponse(generated_password=password)
    except Exception as exc:
        logger.error("Unexpected error in generate_password: %s", exc, exc_info=True)
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred while generating the password.",
        )


@app.get(
    "/api/health",
    summary="Health check",
    tags=["System"],
    include_in_schema=False,
)
async def health_check() -> dict:
    """Simple liveness probe used by monitoring tools."""
    return {"status": "ok", "service": "password-leak-checker"}


# ---------------------------------------------------------------------------
# Static File Serving (frontend)
# ---------------------------------------------------------------------------
# Mounted AFTER API routes so that /api/* is never intercepted by StaticFiles.
if FRONTEND_DIR.exists():
    app.mount(
        "/",
        StaticFiles(directory=str(FRONTEND_DIR), html=True),
        name="static",
    )
    logger.info("Serving frontend from %s", FRONTEND_DIR)
else:
    logger.warning(
        "Frontend directory not found at %s — static file serving disabled.",
        FRONTEND_DIR,
    )
