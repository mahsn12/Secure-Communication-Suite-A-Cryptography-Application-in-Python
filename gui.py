"""Secure Communication Suite: desktop app.

Start the server first (python -m network.server), then run: python gui.py
"""

import json
import queue
import threading
import time
import tkinter as tk
from collections import Counter, defaultdict
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter.scrolledtext import ScrolledText

from crypto_suite import key_manager
from crypto_suite.hashing import hash_file, sha256
from crypto_suite.public_key import key_to_pem
from network.client import Client, printable, save_file


class App:
    """The window. Slow work runs in a background thread, so the window never freezes.

    Tkinter may only be used from the main thread, so background threads put
    functions in self.events, and the main thread calls them.
    """

    def __init__(self, root):
        self.root = root
        self.client = None
        self.busy = False
        self.events = queue.Queue()

        root.title("Secure Communication Suite")
        root.geometry("900x650")
        root.protocol("WM_DELETE_WINDOW", self.close)

        self.status = tk.StringVar()
        ttk.Label(root, textvariable=self.status, padding=6).pack(side="bottom", fill="x")
        self.page = ttk.Frame(root)
        self.show_login()
        self.process_events()

    # --- Background work ---

    def run(self, task, on_success):
        """Run task() in the background, then on_success(result) in the main thread."""
        if self.busy:
            return
        self.busy = True
        self.status.set("Working...")

        def work():
            try:
                result = task()
            except (ValueError, OSError) as error:
                self.events.put(lambda error=error: self.finish(self.show_error, error))
            else:
                self.events.put(lambda: self.finish(on_success, result))

        threading.Thread(target=work, daemon=True).start()

    def finish(self, callback, value):
        self.busy = False
        self.status.set("Ready")
        callback(value)

    def process_events(self):
        while not self.events.empty():
            self.events.get()()
        self.root.after(100, self.process_events)

    def show_error(self, error):
        self.status.set(f"Error: {error}")
        messagebox.showerror("Error", str(error), parent=self.root)
        if isinstance(error, ConnectionError) and self.client:
            self.client.close()
            self.client = None
            self.show_login()

    def close(self):
        if self.client:
            self.client.close()
        self.root.destroy()

    # --- Login page ---

    def new_page(self):
        self.page.destroy()
        self.page = ttk.Frame(self.root, padding=10)
        self.page.pack(fill="both", expand=True)

    def show_login(self):
        self.users = {}  # name -> True if online
        self.chats = defaultdict(list)  # name -> lines of the chat, as (text, tag)
        self.unread = Counter()  # name -> number of unread messages
        self.contact = None  # the user whose chat is open

        self.new_page()
        form = ttk.Frame(self.page)
        form.place(relx=0.5, rely=0.4, anchor="center")

        ttk.Label(form, text="Secure Communication Suite", font=("Segoe UI", 18, "bold")).grid(
            columnspan=2, pady=(0, 20)
        )
        ttk.Label(form, text="Username").grid(row=1, column=0, sticky="w")
        self.username_entry = ttk.Entry(form, width=30)
        self.username_entry.grid(row=1, column=1, pady=5)
        ttk.Label(form, text="Password").grid(row=2, column=0, sticky="w")
        self.password_entry = ttk.Entry(form, width=30, show="*")
        self.password_entry.grid(row=2, column=1, pady=5)

        buttons = ttk.Frame(form)
        buttons.grid(row=3, columnspan=2, pady=15)
        ttk.Button(buttons, text="Login", command=self.sign_in).pack(side="left", padx=5)
        ttk.Button(buttons, text="Register", command=lambda: self.sign_in(register=True)).pack(
            side="left", padx=5
        )
        self.password_entry.bind("<Return>", lambda event: self.sign_in())
        self.username_entry.focus()

    def sign_in(self, register=False):
        username = self.username_entry.get().strip().lower()
        password = self.password_entry.get()

        def task():
            try:
                client = Client(self.on_message, self.on_users)
            except OSError:
                raise ValueError(
                    "Cannot reach the server. Start it first: python -m network.server"
                ) from None
            try:
                if register:
                    client.register(username, password)
                client.login(username, password)
            except (ValueError, OSError):
                client.close()
                raise
            return client

        self.run(task, self.show_main)

    # --- Main page ---

    def show_main(self, client):
        self.client = client
        self.root.title(f"Secure Communication Suite - {client.username}")
        self.status.set(f"Logged in: {client.username}")
        self.new_page()
        tabs = ttk.Notebook(self.page)
        tabs.pack(fill="both", expand=True)
        for title, build in (
            ("Chat", self.build_chat),
            ("Files & Hash", self.build_files),
            ("My Keys", self.build_keys),
        ):
            tab = ttk.Frame(tabs, padding=10)
            tabs.add(tab, text=title)
            build(tab)

    def build_chat(self, tab):
        self.contact_list = ttk.Treeview(tab, show="tree", selectmode="browse")
        self.contact_list.column("#0", width=170)
        self.contact_list.tag_configure("online", foreground="#1a7f37")
        self.contact_list.tag_configure("offline", foreground="#808080")
        self.contact_list.bind("<<TreeviewSelect>>", lambda event: self.open_chat())
        self.contact_list.pack(side="left", fill="y", padx=(0, 10))

        # Pack the bottom parts first, so the chat area gets the remaining space.
        chat = ttk.Frame(tab)
        chat.pack(side="left", fill="both", expand=True)
        self.chat_title = tk.StringVar(value="Choose a user to start chatting")
        ttk.Label(chat, textvariable=self.chat_title, font=("Segoe UI", 12, "bold")).pack(anchor="w")

        self.server_view = ScrolledText(chat, height=6, state="disabled", font=("Consolas", 9))
        self.server_view.pack(side="bottom", fill="x")
        ttk.Label(chat, text="What the server sees (your last message)").pack(
            side="bottom", anchor="w", pady=(8, 2)
        )
        bottom = ttk.Frame(chat)
        bottom.pack(side="bottom", fill="x")
        ttk.Button(bottom, text="Send file...", command=self.send_file).pack(side="right")
        ttk.Button(bottom, text="Send", command=self.send_message).pack(side="right", padx=5)
        self.message_entry = ttk.Entry(bottom)
        self.message_entry.pack(side="left", fill="x", expand=True)
        self.message_entry.bind("<Return>", lambda event: self.send_message())

        self.chat_view = ScrolledText(
            chat, height=5, state="disabled", font=("Segoe UI", 11), background="#efeae2", padx=8, wrap="word"
        )
        self.chat_view.tag_config("sent", justify="right", background="#d9fdd3", lmargin1=80, lmargin2=80)
        self.chat_view.tag_config("received", background="#ffffff", rmargin=80)
        self.chat_view.tag_config("sent_note", justify="right", foreground="#667781", font=("Segoe UI", 8))
        self.chat_view.tag_config("good", foreground="#1a7f37", font=("Segoe UI", 8))
        self.chat_view.tag_config("bad", foreground="#c62828")
        self.chat_view.pack(fill="both", expand=True, pady=8)
        self.show_contacts()

    def build_files(self, tab):
        ttk.Label(tab, text="Protect files on this computer, or check that a file has not changed.").pack(
            anchor="w"
        )
        buttons = ttk.Frame(tab)
        buttons.pack(anchor="w", pady=8)
        for text, command in (
            ("Encrypt file...", self.encrypt_file),
            ("Decrypt file...", self.decrypt_file),
            ("Hash file (SHA-256)...", self.hash_file),
        ):
            ttk.Button(buttons, text=text, command=command).pack(side="left", padx=(0, 8))
        self.files_view = ScrolledText(tab, state="disabled", font=("Consolas", 9))
        self.files_view.pack(fill="both", expand=True)

    def build_keys(self, tab):
        self.key_status = tk.StringVar()
        ttk.Label(tab, textvariable=self.key_status).pack(anchor="w")
        ttk.Button(tab, text="Replace my keys...", command=self.replace_keys).pack(anchor="w", pady=8)
        self.key_view = ScrolledText(tab, state="disabled", font=("Consolas", 9))
        self.key_view.pack(fill="both", expand=True)
        self.show_keys()

    # --- Chat ---

    def on_users(self, users):
        """Called by the client's background thread."""
        self.events.put(lambda: self.update_users(users))

    def update_users(self, users):
        self.users = users
        self.show_contacts()

    def show_contacts(self):
        """Redraw the user list: online users first, with the number of unread messages."""
        if self.client is None:
            return  # still logging in: the chat page will call this again
        self.contact_list.delete(*self.contact_list.get_children())
        for name, online in sorted(self.users.items(), key=lambda user: (not user[1], user[0])):
            if name != self.client.username:
                unread = f"  ({self.unread[name]})" if self.unread[name] else ""
                tag = "online" if online else "offline"
                self.contact_list.insert("", "end", iid=name, text=f"● {name}{unread}", tags=tag)
        if self.contact:
            self.contact_list.selection_set(self.contact)
            self.chat_title.set(f"{self.contact} ({'online' if self.users[self.contact] else 'offline'})")

    def open_chat(self):
        selection = self.contact_list.selection()
        if not selection or selection[0] == self.contact:
            return
        self.contact = selection[0]
        self.unread[self.contact] = 0
        self.show_contacts()
        write(self.chat_view, "", replace=True)
        for text, tag in self.chats[self.contact]:
            self.write_chat_line(text, tag)
        self.message_entry.focus()

    def add_to_chat(self, contact, text, tag):
        """Remember a line of a chat, and show it if that chat is open."""
        self.chats[contact].append((text, tag))
        if contact == self.contact:
            self.write_chat_line(text, tag)

    def write_chat_line(self, text, tag):
        write(self.chat_view, text, tag)
        write(self.chat_view, "\n")  # without the tag, so the colour covers only the text

    def send_message(self):
        contact, text = self.contact, self.message_entry.get()

        def on_success(body, delivered):
            self.message_entry.delete(0, "end")
            self.show_sent(contact, text, body, delivered)

        if contact and text:
            self.run(lambda: self.client.send(contact, text.encode()), lambda result: on_success(*result))

    def send_file(self):
        contact = self.contact
        if contact and (path := filedialog.askopenfilename(parent=self.root)):
            self.run(
                lambda: self.client.send_file(contact, path),
                lambda result: self.show_sent(contact, f"[file] {path}", *result),
            )

    def show_sent(self, contact, text, body, delivered):
        note = "Encrypted and signed" if delivered else "Stored on the server until they are online"
        self.add_to_chat(contact, f" {text} ", "sent")
        self.add_to_chat(contact, f"{note}  {time.strftime('%H:%M')}", "sent_note")
        shortened = {name: value[:50] + "..." for name, value in body.items()}
        write(self.server_view, json.dumps(shortened, indent=2), replace=True)

    def on_message(self, sender, message):
        """Called by the client's background thread."""
        self.events.put(lambda: self.show_message(sender, message))

    def show_message(self, sender, message):
        if message is None:
            self.add_to_chat(sender, "Message REJECTED: changed or not authentic", "bad")
        else:
            if message["filename"] is None:
                text = printable(message["data"].decode(errors="replace"))
            else:
                try:
                    text = f"[file] saved to {save_file(sender, message)}"
                except OSError as error:
                    text = f"[file] could not be saved: {error}"
            self.add_to_chat(sender, f" {text} ", "received")
            sent_at = time.strftime("%H:%M", time.localtime(message["time"]))
            self.add_to_chat(sender, f"Signature verified  {sent_at}", "good")

        if sender != self.contact:
            self.unread[sender] += 1
            self.show_contacts()

    # --- Files ---

    def encrypt_file(self):
        if path := filedialog.askopenfilename(parent=self.root):
            self.run(
                lambda: key_manager.encrypt_user_file(self.client.username, path),
                lambda result: write(
                    self.files_view,
                    f"Encrypted: {result}\nKeep the .key file too: it is needed to decrypt.\n\n",
                ),
            )

    def decrypt_file(self):
        path = filedialog.askopenfilename(parent=self.root, filetypes=[("Encrypted files", "*.enc")])
        if path and (password := self.ask_password()):
            self.run(
                lambda: key_manager.decrypt_user_file(self.client.username, password, path),
                lambda result: write(self.files_view, f"Decrypted: {result}\n\n"),
            )

    def hash_file(self):
        if path := filedialog.askopenfilename(parent=self.root):
            self.run(
                lambda: hash_file(path),
                lambda result: write(self.files_view, f"{path}\nSHA-256: {result}\n\n"),
            )

    # --- Keys ---

    def show_keys(self):
        username = self.client.username
        pem = key_to_pem(key_manager.get_public_key(username))
        expired = key_manager.keys_expired(username)
        self.key_status.set(
            "Your keys are older than 90 days. Please replace them." if expired else "Your keys are valid."
        )
        write(
            self.key_view,
            f"Your public key (safe to share):\n\n{pem.decode()}\n\nSHA-256: {sha256(pem)}\n\n"
            "Your private key is stored encrypted with your password.",
            replace=True,
        )

    def replace_keys(self):
        confirmed = messagebox.askyesno(
            "Replace keys",
            "Files you encrypted on disk with the old keys can no longer be decrypted. Continue?",
            parent=self.root,
        )
        if confirmed and (password := self.ask_password()):
            self.run(lambda: self.client.rotate_keys(password), lambda result: self.show_keys())

    def ask_password(self):
        return simpledialog.askstring("Password", "Your password:", show="*", parent=self.root)


def write(view, text, tag=None, replace=False):
    """Add text to a read-only text area."""
    view.config(state="normal")
    if replace:
        view.delete("1.0", "end")
    view.insert("end", text, tag or ())
    view.config(state="disabled")
    view.see("end")


if __name__ == "__main__":
    window = tk.Tk()
    App(window)
    window.mainloop()
