import ctypes
from datetime import datetime
import os
import re
import string
import subprocess
import sys


def is_admin() -> bool:
    """Checks if the script is running with Administrator privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def elevate_if_needed():
    """Relaunches the script with UAC elevation if not already running as Admin."""
    if is_admin():
        return

    print("[*] Requesting Administrator privileges via UAC...")
    script_path = os.path.abspath(sys.argv[0])
    # Preserve any CLI arguments (such as a custom output directory)
    extra_args = " ".join(f'"{arg}"' for arg in sys.argv[1:])
    params = f'"{script_path}" {extra_args}'.strip()

    # Trigger UAC prompt and open an elevated console window
    ret = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        sys.executable,
        params,
        None,
        1,  # SW_SHOWNORMAL: ensures the command window opens visibly
    )

    # ShellExecuteW returns a value > 32 if the elevation launch succeeded
    if ret <= 32:
        print(
            f"[!] UAC elevation failed or was declined by the user (Code: {ret})."
        )
        input("\nPress Enter to exit...")
        sys.exit(1)

    # Exit the original non-elevated process
    sys.exit(0)


def resolve_output_dir() -> str:
    """Determines the destination folder from CLI args or defaults to a local triage folder."""
    if len(sys.argv) > 1:
        target_dir = os.path.abspath(sys.argv[1])
    else:
        # Default to a 'Triage_Output' folder in the same directory as the script
        script_dir = os.path.dirname(os.path.abspath(sys.argv[0]))
        target_dir = os.path.join(script_dir, "Triage_Output")

    os.makedirs(target_dir, exist_ok=True)
    return target_dir


def get_active_drives() -> list[str]:
    """Detects all currently mounted drive letters (e.g., ['C:', 'D:'])."""
    drives = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for letter in string.ascii_uppercase:
        if bitmask & 1:
            drives.append(f"{letter}:")
        bitmask >>= 1
    return drives


def run_command(cmd: list[str]) -> str:
    """Executes a Windows command and returns combined stdout/stderr."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, check=False
        )
        return result.stdout + result.stderr
    except Exception as e:
        return f"Error executing {' '.join(cmd)}: {e}"


def parse_bde_status(output: str) -> dict:
    """Parses Protection Status and Key Protectors from manage-bde -status."""
    status = "Unknown"
    protectors = []

    # Extract Protection Status (Protection On / Protection Off)
    status_match = re.search(r"Protection Status:\s*(.+)", output)
    if status_match:
        status = status_match.group(1).strip()

    # Extract the indented lines under "Key Protectors:"
    protectors_block = re.search(
        r"Key Protectors:\s*\r?\n((?:\s+.+\r?\n?)+)", output
    )
    if protectors_block:
        lines = protectors_block.group(1).splitlines()
        protectors = [line.strip() for line in lines if line.strip()]

    return {"protection_status": status, "key_protectors": protectors}


def main():
    elevate_if_needed()

    output_dir = resolve_output_dir()
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    computer_name = os.environ.get("COMPUTERNAME", "UNKNOWN_HOST")
    output_path = os.path.join(
        output_dir, f"BitLocker_Triage_{computer_name}_{timestamp}.txt"
    )

    drives = get_active_drives()
    print(f"[*] Starting BitLocker Triage on {computer_name}")
    print(f"[*] Output Directory : {output_dir}")
    print(f"[*] Detected Drives  : {', '.join(drives)}\n")

    report_lines = [
        "==========================================================",
        "BITLOCKER ENCRYPTION TRIAGE REPORT",
        f"Host Name : {computer_name}",
        f"Timestamp : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "==========================================================\n",
    ]

    for drive in drives:
        print(f"[*] Checking drive {drive} ...")
        status_cmd = ["manage-bde", "-status", drive]
        raw_status = run_command(status_cmd)

        # Handle unformatted, optical, or unsupported volumes cleanly
        if "ERROR: An error occurred" in raw_status:
            print(
                f"    [-] {drive} is not a BitLocker-compatible volume or has no media.\n"
            )
            report_lines.append(f"Drive {drive}: Not a valid BitLocker volume.\n")
            report_lines.append("-" * 58 + "\n")
            continue

        parsed = parse_bde_status(raw_status)
        prot_status = parsed["protection_status"]
        protectors = parsed["key_protectors"]

        print(f"    [+] Protection Status : {prot_status}")
        print(
            f"    [+] Key Protectors    : {', '.join(protectors) if protectors else 'None'}"
        )

        report_lines.append(f"Drive Letter      : {drive}")
        report_lines.append(f"Protection Status : {prot_status}")
        report_lines.append(
            f"Key Protectors    : {', '.join(protectors) if protectors else 'None'}"
        )

        # If Protection Status is On (or protectors exist), run -protectors -get
        if "Protection On" in prot_status or protectors:
            print(
                f"    [!] Protectors active on {drive}. Retrieving protector details..."
            )
            get_cmd = ["manage-bde", "-protectors", "-get", drive]
            raw_protectors = run_command(get_cmd)

            report_lines.append(
                f"\n--- Detailed Protector Output (manage-bde -protectors -get {drive}) ---"
            )
            report_lines.append(raw_protectors.strip())

        report_lines.append("\n" + "-" * 58 + "\n")
        print()

    # Write results to the routed triage text file
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(report_lines))

    print(f"[+] Triage complete. Report saved to:\n    {output_path}")
    input("\nPress Enter to close this window...")


if __name__ == "__main__":
    main()