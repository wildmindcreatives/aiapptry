from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from fastapi import Request
import redis
import os
from dotenv import load_dotenv

load_dotenv()

# Use Redis if available, otherwise fallback to memory
try:
    redis_url = os.getenv("REDIS_URL", "redis://localhost:6379")
    redis_client = redis.from_url(redis_url)
    redis_client.ping()
    storage_uri = redis_url
except:
    # Fallback to memory storage for development
    storage_uri = "memory://"

limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=storage_uri,
    default_limits=["1000/day", "100/hour"]
)

def get_limiter():
    return limiter