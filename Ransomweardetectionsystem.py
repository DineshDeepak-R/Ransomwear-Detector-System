import os
import time
import hashlib
import threading
import tkinter as tk
from tkinter import filedialog, scrolledtext, messagebox
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class RansomwareDetector(FileSystemEventHandler):
    def __init__(self, watch_folder, log_callback):
        self.watch_folder = watch_folder
        self.file_hashes = {}
        self.log_callback = log_callback
        self.load_file_hashes()

    def load_file_hashes(self):
        for dirpath, _, filenames in os.walk(self.watch_folder):
            for file in filenames:
                filepath = os.path.join(dirpath, file)
                self.file_hashes[filepath] = self.get_file_hash(filepath)

    def get_file_hash(self, filepath):
        sha256_hash = hashlib.sha256()
        try:
            with open(filepath, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except Exception:
            return None

    def on_modified(self, event):
        if event.is_directory:
            return
        filepath = event.src_path
        old_hash = self.file_hashes.get(filepath)
        new_hash = self.get_file_hash(filepath)
        if old_hash and new_hash and old_hash != new_hash:
            self.log_callback(f"[ALERT] File modified: {filepath} (Possible encryption detected)")
        self.file_hashes[filepath] = new_hash

class RansomwareDetectionApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Ransomware Detection System")
        self.root.geometry("700x500")

        self.folder_path = tk.StringVar()

        tk.Label(root, text="Folder to Monitor:", font=("Arial", 12)).pack(pady=10)
        path_frame = tk.Frame(root)
        path_frame.pack(pady=5)
        tk.Entry(path_frame, textvariable=self.folder_path, width=60).pack(side=tk.LEFT, padx=5)
        tk.Button(path_frame, text="Browse", command=self.browse_folder).pack(side=tk.LEFT)

        self.log_area = scrolledtext.ScrolledText(root, width=80, height=20, state='disabled')
        self.log_area.pack(pady=10)

        self.start_button = tk.Button(root, text="Start Monitoring", command=self.start_monitoring)
        self.start_button.pack(pady=10)

        self.observer = None

    def browse_folder(self):
        folder_selected = filedialog.askdirectory()
        if folder_selected:
            self.folder_path.set(folder_selected)

    def log(self, message):
        self.log_area.config(state='normal')
        self.log_area.insert(tk.END, message + "\n")
        self.log_area.config(state='disabled')
        self.log_area.yview(tk.END)

    def start_monitoring(self):
        folder = self.folder_path.get()
        if not folder or not os.path.isdir(folder):
            messagebox.showerror("Error", "Please select a valid folder to monitor.")
            return

        if self.observer:
            self.observer.stop()
            self.observer.join()

        self.log_area.config(state='normal')
        self.log_area.delete('1.0', tk.END)
        self.log_area.config(state='disabled')
        self.log(f"Starting ransomware detection on: {folder}")

        event_handler = RansomwareDetector(folder, self.log)
        self.observer = Observer()
        self.observer.schedule(event_handler, path=folder, recursive=True)
        self.observer.start()

        # Run observer in a separate thread to keep UI responsive
        threading.Thread(target=self.observe, daemon=True).start()
        self.start_button.config(state='disabled')

    def observe(self):
        try:
            while True:
                time.sleep(1)
        except Exception:
            pass

    def on_closing(self):
        if self.observer:
            self.observer.stop()
            self.observer.join()
        self.root.destroy()

if __name__ == "__main__":
    root = tk.Tk()
    app = RansomwareDetectionApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_closing)
    root.mainloop()
