FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /ingestion .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
COPY --from=build /ingestion /usr/local/bin/ingestion
EXPOSE 9100
CMD ["ingestion"]
