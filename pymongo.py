
from pymongo import MongoClient
uri = "mongodb+srv://epicc668_db_user:wPh8Nu85uXkPZNIa@network-security-system.jxtt303.mongodb.net/"
client = MongoClient(uri)
try:
    client.admin.command("ping")
    print("Connected successfully")
    client.close()

except Exception as e:
    raise Exception(
        "The following error occurred: ", e)