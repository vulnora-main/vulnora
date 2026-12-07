# Vulnora

Automated recon, vulnerability scanning and reporting with a web interface.

## First-time setup

    cp .env.example .env
    # replace the text in .env with your own long random key (openssl rand -hex 24)
    sudo docker compose up --build

Open https://localhost:5000 and log in with the key from .env.

Scan only systems you own or have written permission to test.

## Credit

Vulnora is based on OWASP Nettacker (https://github.com/OWASP/Nettacker),
licensed under the Apache License 2.0. See LICENSE and NOTICE.
