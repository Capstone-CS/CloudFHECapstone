
# Use Python 3.14 inside the container
FROM python:3.14-slim

# Set the working directory inside the container
WORKDIR /app

# Install Flask and TenSEAL
RUN pip install --no-cache-dir flask tenseal==0.3.18

# Copy our cloud application into the container
COPY app.py .

# Document the port our Flask server uses
EXPOSE 5000

# Start our cloud server
CMD ["python", "app.py"]
