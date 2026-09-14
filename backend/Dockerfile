# Step 1: Build the Go binary
FROM golang:1.21-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -o main .

# Step 2: Create a lightweight image to run it
FROM alpine:latest
WORKDIR /root/
COPY --from=builder /app/main .
# Create the directory your Go code uses for file uploads
RUN mkdir -p /opt/edms/data
EXPOSE 8080
CMD ["./main"]
