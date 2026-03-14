# Group repository for Secure Programming UG-91 (2025 Semester 2)
## Group members: Aidan, Avintha, Abdullah, Dean, and Kian
## Group number: UG-91
## Contacts: a1827133@adelaide.edu.au

## Project Description
Web chat system created using websockets in python that uses RSA-OAEP with SHA-256 to encrypt messages. Chat system functionality includes: file transfers, private messaging between users, public messaging, and group messaging. This project was developed using Python 3.10.12. Ensure Python 3.10+ is installed.

## Features
- Public messaging channel
- Private messaging between users
- File transfers
- Group messaging
- Message encryption using SHA256
- User authentication (signup/login)

## Setup instructions for running the chat system
1. The project repository must be in a folder on a local machine.
2. Repository must be opened in VS code.
3. Run the command below to install all dependencies:
```bash
pip install -r requirements.txt
```
These include:
    * websockets
    * blinker
    * rsa
    * cryptography
    * bcrypt
    * pycryptodome
    
4. Initialise the database by opening a new terminal and running the following commands in order:
   ```bash
   cd database
   sqlite3 chat.db < dbinit.sql
   ```
   **Note for multiple servers**: If running multiple servers on the same host, each server MUST use a different database file. Configure this in each server's YAML config file (e.g., `database: "chat2.db"`), and repeat the initialization steps for each database:
   ```bash
   sqlite3 chat2.db < dbinit.sql
   sqlite3 chat3.db < dbinit.sql
   ```
5. To ensure the database is functioning correctly, run the following code in the database folder:
   ```bash
   sqlite3 chat.db
   .tables
   .schema users
   SELECT * FROM users;
   ```
The contents of these commands should mirror the data in the dbinit.sql and init_db.py files.
If you ever need to leave the database, you can use the command:
```bash
.quit
```
6. To start the server, open a new terminal and run:
   ```bash
   python3 -m server.server
   ```
   Or specify a custom configuration file:
   ```bash
   python3 -m server.server -c server/config.yaml
   ```
You must wait until it says the server is running on local port 8080.
7. To run the client, open a new terminal and run:
    ```bash
    python3 -m client.client
    ```
The client will then prompt you to sign up by typing '1'. Afterwards, you must type in a viable username and password. The password must be 8 characters in length and use both numbers and letters.
8. After creating an account in the terminal. You must then log in by typing in '2'. This will have the server welcome the client to the chat system.
9. To test if the clients can interact with each other, you need to open another terminal with a second client. You can then message each other on the public or private message channels.

## Usage examples
Database example:
```bash
# Go to the database folder
cd database

# Initialize the database using the provided SQL script
sqlite3 chat.db < dbinit.sql

# Check the database contents
sqlite3 chat.db
sqlite> .tables
users   messages   files   ...

# Check schema of the users table
sqlite> .schema users

# Verify initial data in the users table
sqlite> SELECT * FROM users;

# Exit sqlite3
sqlite> .quit
```

Server example:
```bash
# Run the server (ensure you are in the root project folder)
python3 -m server.server
[*] Server running on ws://localhost:8080

# Run with custom configuration
python3 -m server.server -c server/config.yaml
[*] Loading config from server/config.yaml
[*] Server ID: 12345678-1234-4abc-8abc-123456789012
[*] Server running on ws://localhost:8080

# Run multiple servers in mesh mode (separate terminals)
python3 -m server.server -c server/config.yaml
python3 -m server.server -c server/config2.yaml
python3 -m server.server -c server/config3.yaml
```

Client example:
```bash
# Open a new terminal for each client
python3 -m client.client
1: Sign up, 2: Login, 3: Exit: 1
Enter User ID: 123
Enter Password: password123
Sign up successful!

1: Sign up, 2: Login, 3: Exit: 2
Enter User ID: 123
Enter Password: password123
Login successful! Welcome, 123
[*] Connected. Use /sendfile /list, /all <msg>, /tell <user> <msg>, /quit.

> /all Hello everyone!
[ALL✓] 123: Hello everyone!

> /list
[ONLINE] ['123', '122']

> /sendfile test.txt
[*] File 'test.txt' sent.
```

Running the client on a custom port/host:
```bash
# Connect to a server on port 8081
python3 -m client.client -p 8081

# Or specify both host and port
python3 -m client.client -H 127.0.0.1 -p 8081
```

## Troubleshooting
    - Ensure SQLite3 is installed
    - Ensure Python version is >= 3.10
    - If websockets fail to connect, check that server is running on port 8080
