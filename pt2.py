import re
import time
from collections import defaultdict
import subprocess
# Log file path (adjust to your system)
#NOT NEEDED ANYMORE log_file = "/var/log/system.log" # Example: /var/log/auth.log on Linux
# Failed login threshold
threshold = 5
time_window = 600 # 10 minutes in seconds
# Dictionary to store failed login attempts (IP: [timestamps])
failed_attempts = defaultdict(list)
def analyze_logs():
	while True:
		try:
			#Get logs
			result = subprocess.run(
			["journalctl", "-u", "ssh", "--since", "1 minute ago", "-o", "cat"],
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE
            )
			logs = result.stdout.decode('utf-8')

			for line in logs.splitlines():
				# Regex to extract IP and login status
				match = re.search(
					r"(Failed|failure|invalid|none) password.*from\s+(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})",
					line,
					re.IGNORECASE,
				)
				if match:
					ip = match.group("ip")
					print (f"Failed login attempt from IP: {ip}")
					failed_attempts[ip].append(time.time())
					# Check for threshold
					now = time.time()
					recent_attempts = [
						t for t in failed_attempts[ip] if now - t < time_window
					]
					failed_attempts[ip] = recent_attempts  # Keep only recent attempts
					if len(recent_attempts) >= threshold:
						print(f"ALERT: Potential brute-force attack from IP: {ip}")
							# You could add code here to block the IP (Bonus Challenge)

			time.sleep(10)  # Check 10 seconds for new logs
		
		except Exception as e:
			print(f"An error occurred: {e}")
			break

if __name__ == "__main__":
	analyze_logs()
