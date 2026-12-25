SQL

CREATE TABLE IF NOT EXISTS admins (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id VARCHAR(8) PRIMARY KEY,
    name VARCHAR(100),
    age INT,
    city VARCHAR(100)
);

CREATE TABLE IF NOT EXISTS folders (
    folder_id SERIAL PRIMARY KEY,
    user_id VARCHAR(8),
    folder_name VARCHAR(100)
);

CREATE TABLE IF NOT EXISTS files (
    file_id SERIAL PRIMARY KEY,
    folder_id INT,
    file_name VARCHAR(255),
    file_path TEXT
);

CREATE EXTENSION IF NOT EXISTS pgcrypto;
INSERT INTO admins (username, password_hash)
VALUES ('admin', crypt('admin123', gen_salt('bf')))
ON CONFLICT DO NOTHING;
