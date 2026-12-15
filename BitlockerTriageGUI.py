import ctypes
from datetime import datetime
import os
import re
import string
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext


def is_admin() -> bool:
    """Checks if the script is running with Administrator privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def elevate_if_needed():
    """Relaunches the script or compiled EXE with UAC elevation if not Admin."""
    if is_admin():
        return

    if getattr(sys, "frozen", False):
        # Running as a compiled PyInstaller .exe
        executable = sys.executable
        extra_args = " ".join(f'"{arg}"' for arg in sys.argv[1:])
    else:
        # Running as a standard .py script
        executable = sys.executable
        script_path = os.path.abspath(sys.argv[0])
        extra_args = f'"{script_path}" ' + " ".join(
            f'"{arg}"' for arg in sys.argv[1:]
        )

    ret = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        executable,
        extra_args.strip(),
        None,
        1,  # SW_SHOWNORMAL
    )

    if ret <= 32:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(
            "Elevation Required",
            f"Administrator privileges are required to query BitLocker.\nUAC failed or was declined (Code: {ret}).",
        )
        sys.exit(1)

    sys.exit(0)


def get_base_dir() -> str:
    """Returns the folder containing the .exe or .py script."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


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
    """Executes a Windows command silently without flashing console windows."""
    try:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            startupinfo=startupinfo,
            creationflags=creationflags,
        )
        return result.stdout + result.stderr
    except Exception as e:
        return f"Error executing {' '.join(cmd)}: {e}"


def parse_bde_status(output: str) -> dict:
    """Parses Protection Status and Key Protectors from manage-bde -status."""
    status = "Unknown"
    protectors = []

    status_match = re.search(r"Protection Status:\s*(.+)", output)
    if status_match:
        status = status_match.group(1).strip()

    protectors_block = re.search(
        r"Key Protectors:\s*\r?\n((?:\s+.+\r?\n?)+)", output
    )
    if protectors_block:
        lines = protectors_block.group(1).splitlines()
        protectors = [line.strip() for line in lines if line.strip()]

    return {"protection_status": status, "key_protectors": protectors}


class BitLockerTriageApp:

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("BitLocker Triage Tool (Admin)")
        self.root.geometry("680x460")
        self.root.minsize(580, 380)

        default_dir = (
            os.path.abspath(sys.argv[1])
            if len(sys.argv) > 1
            else os.path.join(get_base_dir(), "Triage_Output")
        )
        self.output_dir_var = tk.StringVar(value=default_dir)
        self.last_saved_file = None

        self._build_ui()

    def _build_ui(self):
        # Top Frame: Folder Selection
        top_frame = tk.Frame(self.root, padx=12, pady=12)
        top_frame.pack(fill=tk.X)

        tk.Label(
            top_frame, text="Save Results To:", font=("Segoe UI", 9, "bold")
        ).pack(anchor=tk.W)

        path_row = tk.Frame(top_frame)
        path_row.pack(fill=tk.X, pady=(4, 0))

        self.dir_entry = tk.Entry(
            path_row, textvariable=self.output_dir_var, font=("Segoe UI", 9)
        )
        self.dir_entry.pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8), ipady=3
        )

        self.browse_btn = tk.Button(
            path_row, text="Browse...", width=12, command=self.browse_folder
        )
        self.browse_btn.pack(side=tk.RIGHT)

        # Action Frame: Run & Open Folder Buttons
        btn_frame = tk.Frame(self.root, padx=12, pady=4)
        btn_frame.pack(fill=tk.X)

        self.run_btn = tk.Button(
            btn_frame,
            text="Run BitLocker Triage",
            font=("Segoe UI", 9, "bold"),
            bg="#0067C0",
            fg="white",
            padx=14,
            pady=4,
            command=self.start_triage,
        )
        self.run_btn.pack(side=tk.LEFT)

        self.open_folder_btn = tk.Button(
            btn_frame,
            text="Open Output Folder",
            padx=10,
            pady=4,
            state=tk.DISABLED,
            command=self.open_output_folder,
        )
        self.open_folder_btn.pack(side=tk.LEFT, padx=(8, 0))

        # Log Output Box
        log_frame = tk.Frame(self.root, padx=12, pady=10)
        log_frame.pack(fill=tk.BOTH, expand=True)

        tk.Label(
            log_frame, text="Triage Console Output:", font=("Segoe UI", 9)
        ).pack(anchor=tk.W)

        self.log_box = scrolledtext.ScrolledText(
            log_frame,
            font=("Consolas", 9),
            state=tk.DISABLED,
            bg="#1E1E1E",
            fg="#DCDCDC",
            padx=8,
            pady=8,
        )
        self.log_box.pack(fill=tk.BOTH, expand=True, pady=(4, 0))

    def browse_folder(self):
        selected = filedialog.askdirectory(
            initialdir=self.output_dir_var.get(),
            title="Select Triage Output Folder",
        )
        if selected:
            self.output_dir_var.set(os.path.normpath(selected))

    def log(self, message: str):
        """Thread-safe logging to the GUI console."""

        def _append():
            self.log_box.configure(state=tk.NORMAL)
            self.log_box.insert(tk.END, message + "\n")
            self.log_box.see(tk.END)
            self.log_box.configure(state=tk.DISABLED)

        self.root.after(0, _append)

    def clear_log(self):
        self.log_box.configure(state=tk.NORMAL)
        self.log_box.delete("1.0", tk.END)
        self.log_box.configure(state=tk.DISABLED)

    def open_output_folder(self):
        folder = self.output_dir_var.get().strip()
        if os.path.isdir(folder):
            os.startfile(folder)

    def start_triage(self):
        output_dir = self.output_dir_var.get().strip()
        if not output_dir:
            messagebox.showwarning(
                "Invalid Path", "Please select a valid destination folder."
            )
            return

        self.clear_log()
        self.run_btn.configure(state=tk.DISABLED)
        self.browse_btn.configure(state=tk.DISABLED)
        self.open_folder_btn.configure(state=tk.DISABLED)

        threading.Thread(
            target=self._run_triage_worker, args=(output_dir,), daemon=True
        ).start()

    def _run_triage_worker(self, output_dir: str):
        try:
            os.makedirs(output_dir, exist_ok=True)
            timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            computer_name = os.environ.get("COMPUTERNAME", "UNKNOWN_HOST")
            output_path = os.path.join(
                output_dir, f"BitLocker_Triage_{computer_name}_{timestamp}.txt"
            )

            drives = get_active_drives()
            self.log(f"[*] Starting BitLocker Triage on {computer_name}")
            self.log(f"[*] Output Directory : {output_dir}")
            self.log(f"[*] Detected Drives  : {', '.join(drives)}\n")

            report_lines = [
                "==========================================================",
                "BITLOCKER ENCRYPTION TRIAGE REPORT",
                f"Host Name : {computer_name}",
                f"Timestamp : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                "==========================================================\n",
            ]

            for drive in drives:
                self.log(f"[*] Checking drive {drive} ...")
                raw_status = run_command(["manage-bde", "-status", drive])

                if "ERROR: An error occurred" in raw_status:
                    self.log(
                        f"    [-] {drive} is not a BitLocker-compatible volume or has no media.\n"
                    )
                    report_lines.append(
                        f"Drive {drive}: Not a valid BitLocker volume.\n"
                    )
                    report_lines.append("-" * 58 + "\n")
                    continue

                parsed = parse_bde_status(raw_status)
                prot_status = parsed["protection_status"]
                protectors = parsed["key_protectors"]

                self.log(f"    [+] Protection Status : {prot_status}")
                self.log(
                    f"    [+] Key Protectors    : {', '.join(protectors) if protectors else 'None'}"
                )

                report_lines.append(f"Drive Letter      : {drive}")
                report_lines.append(f"Protection Status : {prot_status}")
                report_lines.append(
                    f"Key Protectors    : {', '.join(protectors) if protectors else 'None'}"
                )

                if "Protection On" in prot_status or protectors:
                    self.log(
                        f"    [!] Protectors active on {drive}. Retrieving protector details..."
                    )
                    raw_protectors = run_command(
                        ["manage-bde", "-protectors", "-get", drive]
                    )
                    report_lines.append(
                        f"\n--- Detailed Protector Output (manage-bde -protectors -get {drive}) ---"
                    )
                    report_lines.append(raw_protectors.strip())

                report_lines.append("\n" + "-" * 58 + "\n")
                self.log("")

            with open(output_path, "w", encoding="utf-8") as f:
                f.write("\n".join(report_lines))

            self.last_saved_file = output_path
            self.log(
                f"[+] Triage complete. Report saved to:\n    {output_path}"
            )
            self.root.after(
                0,
                lambda: messagebox.showinfo(
                    "Complete", f"Triage report saved to:\n{output_path}"
                ),
            )

        except Exception as e:
            self.log(f"[!] Error during triage: {e}")
            self.root.after(
                0,
                lambda: messagebox.showerror(
                    "Error", f"An error occurred:\n{e}"
                ),
            )

        finally:
            self.root.after(0, self._reset_buttons)

    def _reset_buttons(self):
        self.run_btn.configure(state=tk.NORMAL)
        self.browse_btn.configure(state=tk.NORMAL)
        self.open_folder_btn.configure(state=tk.NORMAL)


def main():
    elevate_if_needed()
    root = tk.Tk()
    app = BitLockerTriageApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()