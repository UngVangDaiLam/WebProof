FROM python:3.12-slim
WORKDIR /app

# Chromium + driver cho XSS browser verifier (selenium điều khiển trình duyệt thật để
# xác nhận JS thực thi). python:3.12-slim không có sẵn trình duyệt → không có dòng này
# thì mọi finding XSS mãi "unconfirmed" (WebDriverException).
RUN apt-get update && apt-get install -y --no-install-recommends \
        chromium chromium-driver \
    && rm -rf /var/lib/apt/lists/*
ENV CHROME_BIN=/usr/bin/chromium \
    CHROMEDRIVER=/usr/bin/chromedriver

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# bWAPP là target mặc định của stack này (docker-compose.bwapp.yml), nên form
# "Quét mới" điền sẵn đúng bWAPP. Quét DVWA thì sửa trên UI, hoặc
# cp config.docker.yaml config.yaml rồi dựng lại.
RUN cp config.bwapp.yaml config.yaml
EXPOSE 5001
CMD ["python", "-m", "flask", "--app", "dashboard.app", "run", "--host", "0.0.0.0", "--port", "5001"]
