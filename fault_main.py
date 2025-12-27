import subprocess


if __name__ == "__main__":
    subprocess.run(["ipconfig", "/all"], check=True)
