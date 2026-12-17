import argparse
from .store import SQLiteUsers, Denied

parser = argparse.ArgumentParser(description="Create a single-use setup code valid for 15 minutes")
parser.add_argument("database", help="Absolute path of this application's user database")
args = parser.parse_args()
try:
    print(SQLiteUsers(args.database).setup_code())
except Denied:
    parser.error("This application already has its first administrator.")
