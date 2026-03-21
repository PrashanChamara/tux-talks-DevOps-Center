# Copyright (c) 2026 Prashan Chamara - Tux-Talks
"""
Gunicorn configuration for production deployment.

Start with:
    gunicorn -c gunicorn.conf.py app:app

Or with Flask-SocketIO (requires eventlet worker):
    gunicorn -c gunicorn.conf.py "app:socketio.run(app)"

NOTE: For WebSocket (SocketIO) support use eventlet worker class.
"""
import multiprocessing

# Worker config
worker_class  = "eventlet"          # required for Flask-SocketIO
workers       = 1                   # eventlet is single-process; SocketIO handles concurrency internally
worker_connections = 1000

# Network
bind          = "0.0.0.0:5000"
timeout       = 120                 # seconds before killing a hung worker
keepalive     = 5

# Logging
accesslog     = "logs/access.log"
errorlog      = "logs/error.log"
loglevel      = "info"
access_log_format = '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s" %(D)sms'

# Security
forwarded_allow_ips = "127.0.0.1"  # trust X-Forwarded-For only from localhost (nginx)
