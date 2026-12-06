FROM node:24-alpine

WORKDIR /app

COPY package.json ./
COPY src ./src

RUN mkdir -p /app/logs

EXPOSE 4100

CMD ["node", "src/server.ts"]
