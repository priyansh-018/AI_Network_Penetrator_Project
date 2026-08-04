import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # Your Cloud MongoDB connection string
    MONGO_URI = "mongodb+srv://priyansh191882_db_user:BKPMVvGWjoaXYaWb@aipenetration.lbltc7o.mongodb.net/argus?retryWrites=true&w=majority&appName=AiPenetration"

    # Database Name
    DB_NAME = "argus_db"

    # Collections
    USERS_COLLECTION = "users"
    SCANS_COLLECTION = "scans"
