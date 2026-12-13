FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir pyftpdlib
COPY ftp_server.py .
COPY ftproot ./ftproot
EXPOSE 2121
CMD ["python3", "ftp_server.py"]
