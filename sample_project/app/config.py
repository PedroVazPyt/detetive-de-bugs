"""Configuração da aplicação."""
import os

# FIXME: remover credencial padrão antes de ir para produção
DB_URL = os.environ.get("DB_URL", "postgresql://admin:S3nh4Forte@db.interno:5432/app")
API_KEY = os.environ.get("API_KEY", "sk-FAKE0000000000000000EXEMPLO")
