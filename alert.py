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

def read_components_from_file(file_path):
    """Read component names from a file."""
    if not os.path.exists(file_path):
        logging.error(f"Component list file not found: {file_path}")
        return []
    try:
        with open(file_path, 'r') as f:
            components = [line.strip() for line in f if line.strip()]
        logging.info(f"Successfully read {len(components)} components from {file_path}")
        return components
    except IOError as e:
        logging.error(f"Failed to read component list file: {e}")
        return []

def main():
    """
    Main function.
    """
    # Path to the component list file
    component_file = '/user/home/vulnerable_component_list.txt'

    # Read components from the file
    components = read_components_from_file(component_file)
    if not components:
        logging.warning("No components to process. Exiting.")
        return

    # Flush old rules
    flush_auditd_rules()

    rules = []
    for component_name in components:
        # Find the executable path dynamically
        path = find_executable_path(component_name)
        if path:
            rule = generate_audit_rule(path)
            rules.append(rule)
        else:
            logging.warning(f"Skipping {component_name} as executable path not found.")

    if not rules:
        logging.warning("No audit rules generated. Exiting.")
        return

    audit_rules_file = '/etc/audit/rules.d/dynamic_exec.rules'

    # Write rules for persistent use
    write_rules_to_file(rules, audit_rules_file)

    # Load rules immediately
    load_auditd_rules(audit_rules_file)

if __name__ == "__main__":
    main()
