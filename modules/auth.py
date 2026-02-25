class AuthManager:

    def __init__(self, engine):
        self.engine = engine
        self.authenticated = False

    def login(self, login_url, username, password,
              username_field="username",
              password_field="password"):

        data = {
            username_field: username,
            password_field: password
        }

        response = self.engine.send(
            "POST",
            login_url,
            data=data
        )

        if response and response.status_code == 200:
            self.authenticated = True
            print("[+] Authentication attempt completed.")
        else:
            print("[-] Authentication failed.")