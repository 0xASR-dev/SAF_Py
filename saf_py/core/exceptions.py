"""
Exception Handling for SAF-Py
=============================

Custom exceptions and error handling utilities.
"""

import functools
import time
from typing import Optional, Type, Tuple, Callable, Any
import asyncio

from saf_py.core.logger import get_logger


logger = get_logger('saf_py.exceptions')


# ============== Custom Exceptions ==============

class SAFPyError(Exception):
    """Base exception for SAF-Py."""
    
    def __init__(self, message: str, details: Optional[dict] = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}


class ConfigurationError(SAFPyError):
    """Configuration-related errors."""
    pass


class ScanError(SAFPyError):
    """Scan execution errors."""
    pass


class NetworkError(SAFPyError):
    """Network-related errors."""
    pass


class DatabaseError(SAFPyError):
    """Database-related errors."""
    pass


class AuthenticationError(SAFPyError):
    """Authentication errors."""
    pass


class ValidationError(SAFPyError):
    """Data validation errors."""
    pass


class TimeoutError(SAFPyError):
    """Operation timeout errors."""
    pass


class ResourceNotFoundError(SAFPyError):
    """Resource not found errors."""
    pass


class RateLimitError(SAFPyError):
    """Rate limit exceeded errors."""
    pass


# ============== Retry Decorator ==============

def retry(
    max_attempts: int = 3,
    delay: float = 1.0,
    backoff: float = 2.0,
    exceptions: Tuple[Type[Exception], ...] = (Exception,),
    on_retry: Optional[Callable[[Exception, int], None]] = None
):
    """
    Retry decorator with exponential backoff.
    
    Args:
        max_attempts: Maximum retry attempts
        delay: Initial delay between retries (seconds)
        backoff: Backoff multiplier
        exceptions: Tuple of exceptions to catch
        on_retry: Callback function on retry (exception, attempt)
    """
    def decorator(func):
        @functools.wraps(func)
        def sync_wrapper(*args, **kwargs):
            current_delay = delay
            last_exception = None
            
            for attempt in range(1, max_attempts + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as e:
                    last_exception = e
                    
                    if attempt < max_attempts:
                        logger.warning(
                            f"Retry {attempt}/{max_attempts} for {func.__name__}: {e}"
                        )
                        
                        if on_retry:
                            on_retry(e, attempt)
                        
                        time.sleep(current_delay)
                        current_delay *= backoff
                    else:
                        logger.error(
                            f"All {max_attempts} attempts failed for {func.__name__}"
                        )
            
            raise last_exception
        
        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs):
            current_delay = delay
            last_exception = None
            
            for attempt in range(1, max_attempts + 1):
                try:
                    return await func(*args, **kwargs)
                except exceptions as e:
                    last_exception = e
                    
                    if attempt < max_attempts:
                        logger.warning(
                            f"Retry {attempt}/{max_attempts} for {func.__name__}: {e}"
                        )
                        
                        if on_retry:
                            on_retry(e, attempt)
                        
                        await asyncio.sleep(current_delay)
                        current_delay *= backoff
                    else:
                        logger.error(
                            f"All {max_attempts} attempts failed for {func.__name__}"
                        )
            
            raise last_exception
        
        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        return sync_wrapper
    
    return decorator


def timeout(seconds: float):
    """
    Timeout decorator for sync functions.
    
    Args:
        seconds: Timeout in seconds
    """
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            import signal
            
            def handler(signum, frame):
                raise TimeoutError(f"Function {func.__name__} timed out after {seconds}s")
            
            # Only works on Unix systems
            try:
                old_handler = signal.signal(signal.SIGALRM, handler)
                signal.setitimer(signal.ITIMER_REAL, seconds)
                try:
                    return func(*args, **kwargs)
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                    signal.signal(signal.SIGALRM, old_handler)
            except (AttributeError, ValueError):
                # SIGALRM not available on Windows
                return func(*args, **kwargs)
        
        return wrapper
    return decorator


def async_timeout(seconds: float):
    """
    Timeout decorator for async functions.
    
    Args:
        seconds: Timeout in seconds
    """
    def decorator(func):
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            try:
                return await asyncio.wait_for(
                    func(*args, **kwargs),
                    timeout=seconds
                )
            except asyncio.TimeoutError:
                raise TimeoutError(f"Function {func.__name__} timed out after {seconds}s")
        
        return wrapper
    return decorator


# ============== Error Handler Context Manager ==============

class ErrorHandler:
    """
    Context manager for graceful error handling.
    """
    
    def __init__(
        self,
        default_value: Any = None,
        log_error: bool = True,
        reraise: bool = False,
        exceptions: Tuple[Type[Exception], ...] = (Exception,)
    ):
        """
        Initialize error handler.
        
        Args:
            default_value: Value to return on error
            log_error: Log the error
            reraise: Re-raise the exception
            exceptions: Exceptions to handle
        """
        self.default_value = default_value
        self.log_error = log_error
        self.reraise = reraise
        self.exceptions = exceptions
        self.error = None
    
    def __enter__(self):
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is not None and issubclass(exc_type, self.exceptions):
            self.error = exc_val
            
            if self.log_error:
                logger.error(f"Caught error: {exc_val}")
            
            if self.reraise:
                return False
            
            return True
        
        return False


def safe_execute(func: Callable, *args, default=None, **kwargs) -> Any:
    """
    Safely execute a function, returning default on error.
    
    Args:
        func: Function to execute
        *args: Positional arguments
        default: Default value on error
        **kwargs: Keyword arguments
        
    Returns:
        Function result or default
    """
    try:
        return func(*args, **kwargs)
    except Exception as e:
        logger.debug(f"safe_execute caught: {e}")
        return default
