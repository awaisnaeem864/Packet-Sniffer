import tkinter as tk
from tkinter import ttk
from scapy.all import sniff, IP, TCP, UDP, ICMP
import threading
from datetime import datetime

running = False

# ---------------- ROOT WINDOW ----------------
root = tk.Tk()
root.title("Cyber Packet Analyzer // DARK MODE")
root.geometry("950x520")
root.configure(bg="black")

# ---------------- STYLE ----------------
style = ttk.Style()
style.theme_use("default")

style.configure("Treeview",
    background="black",
    foreground="lime",
    fieldbackground="black",
    rowheight=25,
    font=("Consolas", 10)
)

style.configure("Treeview.Heading",
    background="black",
    foreground="cyan",
    font=("Consolas", 11, "bold")
)

style.map("Treeview",
    background=[("selected", "#003300")],
    foreground=[("selected", "white")]
)

# ---------------- TABLE ----------------
columns = ("time", "source", "destination", "protocol", "info")

tree = ttk.Treeview(root, columns=columns, show="headings")

for col in columns:
    tree.heading(col, text=col.upper())
    tree.column(col, width=170)

tree.pack(fill=tk.BOTH, expand=True)

# ---------------- PACKET HANDLER ----------------
def process_packet(packet):
    if not running:
        return

    if packet.haslayer(IP):
        ip = packet[IP]
        time = datetime.now().strftime("%H:%M:%S")

        protocol = "OTHER"
        info = ""

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            protocol = "TCP"
            info = f"{tcp.sport} → {tcp.dport}"

        elif packet.haslayer(UDP):
            udp = packet[UDP]
            protocol = "UDP"
            info = f"{udp.sport} → {udp.dport}"

        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            info = "Ping Request"

        tree.insert("", 0, values=(
            time,
            ip.src,
            ip.dst,
            protocol,
            info
        ))


# ---------------- SNIFFER THREAD ----------------
def start_sniffing():
    sniff(prn=process_packet, store=False, stop_filter=lambda x: not running)


def run_sniffer():
    global running
    running = True
    threading.Thread(target=start_sniffing, daemon=True).start()


def stop_sniffer():
    global running
    running = False


# ---------------- BUTTONS (HACKER STYLE) ----------------
btn_frame = tk.Frame(root, bg="black")
btn_frame.pack(pady=10)

start_btn = tk.Button(
    btn_frame,
    text="▶ START",
    command=run_sniffer,
    bg="black",
    fg="lime",
    activebackground="green",
    activeforeground="black",
    width=12
)
start_btn.pack(side=tk.LEFT, padx=10)

stop_btn = tk.Button(
    btn_frame,
    text="■ STOP",
    command=stop_sniffer,
    bg="black",
    fg="red",
    activebackground="darkred",
    activeforeground="white",
    width=12
)
stop_btn.pack(side=tk.LEFT, padx=10)


# ---------------- TITLE LABEL ----------------
title = tk.Label(
    root,
    text="CYBER PACKET ANALYZER // LIVE TRAFFIC MONITOR",
    bg="black",
    fg="cyan",
    font=("Consolas", 14, "bold")
)
title.pack()

# ---------------- RUN ----------------
root.mainloop()