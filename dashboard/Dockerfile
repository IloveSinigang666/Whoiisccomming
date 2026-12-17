# ---- Stage 1: build the dashboard SPA (build context = repo root) ----
FROM node:20-alpine AS build
WORKDIR /app
COPY dashboard/package.json dashboard/package-lock.json* ./
RUN npm install
COPY dashboard/ .
RUN npm run build

# ---- Stage 2: nginx serves the landing at / and the dashboard at /app/ ----
FROM nginx:alpine
COPY dashboard/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html/app
COPY landing/index.html /usr/share/nginx/html/index.html
EXPOSE 80
