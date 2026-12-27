FROM python:3.12-slim
RUN pip install --no-cache-dir relayshield-screen==0.3.0 \
 && useradd --create-home app
WORKDIR /app
COPY app.py .
USER app
ENV PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python3 -c "import urllib.request,os; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8080')+'/health', timeout=4)"
CMD ["python3", "app.py"]
