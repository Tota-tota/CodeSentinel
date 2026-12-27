FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --no-audit --no-fund
COPY src ./src
COPY bin ./bin
RUN npm run build

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production
RUN apk add --no-cache git
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY --from=build /app/dist ./dist
COPY --from=build /app/bin ./bin
EXPOSE 4321
ENTRYPOINT ["node", "dist/cli.js"]
CMD ["serve", "/repo", "--host", "0.0.0.0", "--port", "4321", "--in-memory"]
