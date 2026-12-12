FROM node:20-slim
WORKDIR /app
COPY . .
COPY start.sh /usr/local/bin/start.sh
RUN npm ci
ENTRYPOINT ./migrate.sh && node server.js
CMD ["--port", "8080"]
STOPSIGNAL SIGTERMM
