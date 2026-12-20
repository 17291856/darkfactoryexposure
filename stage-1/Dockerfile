FROM node:24.21.0-slim

WORKDIR /app

# Create persistent non-tmpfs data directory for SQLite WAL database
RUN mkdir -p /app/data

COPY package.json ./
COPY src ./src

ENV NODE_ENV=production
ENV PORT=8080
ENV DATA_DIR=/app/data

EXPOSE 8080

CMD ["node", "src/index.js"]
