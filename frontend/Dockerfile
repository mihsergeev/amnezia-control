# Base image by digest, so the CI scan and the release build use the same base.
FROM node:26-alpine@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5 AS build

WORKDIR /build
COPY package.json package-lock.json ./
# no install scripts: none of the dependencies needs one, and swagger-ui pulls a
# telemetry postinstall (@scarf/scarf)
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build

FROM nginx:1.31.10-alpine3.24@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae

# Apply security updates that landed in Alpine after the image was built.
RUN apk add --no-cache --upgrade 'libcrypto3>=3.5.9-r1' 'libssl3>=3.5.9-r1' 'libxslt>=1.1.43-r4' 'zlib>=1.4-r0' \
    'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32'

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /build/dist /usr/share/nginx/html
EXPOSE 80
