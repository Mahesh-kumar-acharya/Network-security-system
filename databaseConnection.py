import os

from dotenv import load_dotenv
from pymongo import MongoClient

load_dotenv()


def check_connection():
    uri = os.getenv("MONGO_URI")
    if not uri:
        raise ValueError("MONGO_URI is not set")

    with MongoClient(uri) as client:
        client.admin.command("ping")

    print("Connected successfully")


if __name__ == "__main__":
    check_connection()
