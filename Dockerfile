FROM node:22-alpine
WORKDIR /app
COPY stdio.mjs ./
ENTRYPOINT ["node", "stdio.mjs"]
