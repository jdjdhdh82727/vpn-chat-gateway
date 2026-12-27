FROM node:22-alpine

WORKDIR /app

RUN apk add --no-cache wget \
  && wget -O server.js "https://raw.githubusercontent.com/jdjdhdh82727/vpn-chat-gateway/refs/heads/main/server.js" \
  && npm init -y \
  && npm install --no-save express

ENV PORT=8080
ENV HOST=0.0.0.0

EXPOSE 8080

CMD ["node", "server.js"]
