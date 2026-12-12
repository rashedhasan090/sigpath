FROM node:20-slim
RUN apt-get update && apt-get install -y tini
COPY . .
ENTRYPOINT ["tini", "--"]
CMD ["node", "server.js"]
