import os
import sys
import json
import pandas as pd
import pymongo
from NetworkSecurity.exception.exception import NetworkSecurityException
from dotenv import load_dotenv

load_dotenv()

MONGO_DB_URL = os.getenv("MONGO_URI")


class NetworkDataExtract:
    def csv_to_json_convertor(self, file_path):
        try:
            data = pd.read_csv(file_path)
            return json.loads(data.to_json(orient="records"))
        except Exception as e:
            raise NetworkSecurityException(e, sys)

    def insert_data_mongodb(self, records, database, collection):
        try:
            if not MONGO_DB_URL:
                raise ValueError("MONGO_URI is not set")
            if not records:
                return 0

            with pymongo.MongoClient(MONGO_DB_URL) as mongo_client:
                result = mongo_client[database][collection].insert_many(records)
                return len(result.inserted_ids)
        except Exception as e:
            raise NetworkSecurityException(e, sys)

if __name__ == "__main__":
    FILE_PATH = "Network_data\\phisingData.csv"
    DATABASE = "Mahesh"
    COLLECTION = "NetworkData"
    networkobj = NetworkDataExtract()
    records = networkobj.csv_to_json_convertor(file_path=FILE_PATH)
    print(records)

    no_of_records = networkobj.insert_data_mongodb(records, DATABASE, COLLECTION)

    print(no_of_records)
