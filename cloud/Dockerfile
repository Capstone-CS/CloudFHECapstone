
FROM python:3.14-slim

WORKDIR /app

RUN pip install --no-cache-dir flask tenseal==0.3.18

COPY app.py .

EXPOSE 5000

CMD ["python", "app.py"]
