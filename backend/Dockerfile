# Step 1: Build the Go binary using the latest Go version
FROM golang:alpine AS builder

RUN apk update && apk upgrade --no-cache

WORKDIR /app

# Copy your code into the container
COPY . .

# Bulletproof dependency check: initialize if missing, then download
RUN [ -f go.mod ] || go mod init edms-backend
RUN go mod tidy

# Build a fully static binary
RUN CGO_ENABLED=0 GOOS=linux go build -o main .

# Step 2: Create a lightweight image to run it
FROM alpine:latest
WORKDIR /root/
COPY --from=builder /app/main .

# Create the directory your Go code uses for file uploads
RUN mkdir -p /opt/edms/data

EXPOSE 8080
CMD ["./main"]
