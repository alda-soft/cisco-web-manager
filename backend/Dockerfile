FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Europe/Istanbul

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# Root olmayan kullanıcı ile çalıştır
# /app root'a ait ve cwm tarafından salt-okunur kalır (uygulama /app altına yazmaz).
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin cwm
USER cwm

EXPOSE 8000

# --no-proxy-headers: uvicorn X-Forwarded-* başlıklarına güvenmez (eski: --forwarded-allow-ips=* her istemciye güveniyordu).
# İstemci IP'si uygulama içinde (app/api/deps.py), yalnızca eş (peer) özel ağdaki nginx ise X-Forwarded-For'dan alınır.

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
