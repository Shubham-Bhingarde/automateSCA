import time
import subprocess
import os
import shlex
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

def flush_auditd_rules():
    """Flush all existing auditd rules."""
    try:
        subprocess.run(['auditctl', '-D'], check=True)
        logging.info("Flushed all existing auditd rules successfully.")
    except subprocess.CalledProcessError as e:
        logging.error(f"Failed to flush auditd rules: {e}")
        raise

def find_executable_path(package_name):
    """Find executable path of the given package using 'which' command."""
    try:
        # Sanitize input
        package_name = shlex.quote(package_name)
        result = subprocess.run(['which', package_name], capture_output=True, text=True, check=False)
        path = result.stdout.strip()
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            logging.info(f"Found executable for '{package_name}': {path}")
            return path
        else:
            logging.warning(f"Executable for '{package_name}' not found or not executable.")
            return None
    except Exception as e:
        logging.error(f"Error finding executable path for {package_name}: {e}")
        return None

def generate_audit_rule(executable_path):
    """
    Generate auditctl rule string to monitor execve syscall for the executable path.
    Watches execution of the binary for all users and programs.
    """
    # Use syscall execve and watch the specific file
    rule = f'-a always,exit -F path={executable_path} -F perm=x -F auid>=1000 -F auid!=unset -k exec_monitor'
    return rule

def write_rules_to_file(rules, filename='/etc/audit/rules.d/dynamic_exec.rules'):
    """Write generated rules to a file for persistent auditd loading."""
    try:
        with open(filename, 'w') as f:
            for rule in rules:
                f.write(rule + '\n')
        logging.info(f"Audit rules written to {filename}")
    except IOError as e:
        logging.error(f"Failed to write audit rules to file: {e}")
        raise

def load_auditd_rules(filename='/etc/audit/rules.d/dynamic_exec.rules'):
    """Load the audit rules from the given file using auditctl."""
    try:
        subprocess.run(['auditctl', '-R', filename], check=True)
        logging.info("Loaded new auditd rules successfully.")
    except subprocess.CalledProcessError as e:
        logging.error(f"Failed to load auditd rules: {e}")
        raise

def main(package_list, calculate_time=False):
    """
    Main function.
    package_list: list of dicts [{ 'name': 'python3', 'version': '3.8.10' }, ...]
    calculate_time: bool, if True, calculates and displays the computing time.
    """
    if calculate_time:
        start_time = time.time()
    # Flush old rules
    flush_auditd_rules()

    rules = []

    for pkg in package_list:
        name = pkg.get('name')
        if not name:
            logging.warning("Skipping package entry with empty name.")
            continue

        # Find the executable path dynamically
        path = find_executable_path(name)
        if path:
            rule = generate_audit_rule(path)
            rules.append(rule)
        else:
            logging.warning(f"Skipping {name} as executable path not found.")

    if not rules:
        logging.warning("No audit rules generated. Exiting.")
        return

    audit_rules_file = '/etc/audit/rules.d/dynamic_exec.rules'

    # Write rules for persistent use
    write_rules_to_file(rules, audit_rules_file)

    # Load rules immediately
    load_auditd_rules(audit_rules_file)

    if calculate_time:
        end_time = time.time()
        logging.info(f"Total execution time: {end_time - start_time:.4f} seconds")

if __name__ == "__main__":
    # Example package list - this would come from your input with dynamic names and versions
    packages = [
        {'name': 'python3', 'version': '3.8.10'},
        {'name': 'curl', 'version': '7.68.0'},
        # Add more as needed
    ]

    main(packages, calculate_time=True)
