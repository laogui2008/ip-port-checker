import sys
import os
import queue
import socket
import sqlite3
import threading
import tkinter as tk
import urllib.request
import ipaddress

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from tkinter import ttk, messagebox

# ============================================================
# 基本配置
# ============================================================

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DB_FILE = os.path.join(BASE_DIR, "port_history.db")

# BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# DB_FILE = os.path.join(BASE_DIR, "port_history.db")

MAX_HISTORY = 15
MAX_WORKERS = 80

IPV4_API = "https://api-ipv4.ip.sb/ip"
IPV6_API = "https://api-ipv6.ip.sb/ip"


class PortCheckerApp:

    def __init__(self, root):

        self.root = root
        self.root.title("IPv4 / IPv6 TCP 端口检测工具")

        # 设置 Windows 窗口标题栏图标
        if getattr(sys, "frozen", False):
            ICON_DIR = getattr(sys, "_MEIPASS", BASE_DIR)
        else:
            ICON_DIR = BASE_DIR

        icon_path = os.path.join(ICON_DIR, "icon.ico")

        if os.path.exists(icon_path):
            self.root.iconbitmap(icon_path)

        # 窗口尺寸
        window_width = 1050
        window_height = 810

        self.root.minsize(850, 650)

        # 主窗口居中显示
        self.root.update_idletasks()

        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()

        x = (screen_width - window_width) // 2
        y = (screen_height - window_height) // 2

        self.root.geometry(f"{window_width}x{window_height}+{x}+{y}")

        # 后台线程消息队列
        self.task_queue = queue.Queue()

        # 检测状态
        self.scan_running = False
        self.completed = 0
        self.total_tasks = 0

        # 公网 IP 查询状态
        self.public_ip_refreshing = False
        self.public_ip_remaining = 0

        # 初始化
        self.init_database()
        self.create_variables()
        self.build_ui()

        self.load_history()

        # 启动时自动获取公网 IP
        self.refresh_public_ips()

        # 定时处理后台消息
        self.root.after(100, self.process_queue)

    # ========================================================
    # 数据库
    # ========================================================

    def init_database(self):

        with sqlite3.connect(DB_FILE) as conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    check_time TEXT NOT NULL
                )
            """)

            conn.commit()

    def save_history(self, ip, port, status):

        check_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        with sqlite3.connect(DB_FILE) as conn:

            conn.execute(
                """
                INSERT INTO history (
                    ip,
                    port,
                    status,
                    check_time
                )
                VALUES (?, ?, ?, ?)
            """,
                (ip, port, status, check_time),
            )

            # 只保留最近15条
            conn.execute(
                """
                DELETE FROM history
                WHERE id NOT IN (
                    SELECT id
                    FROM history
                    ORDER BY id DESC
                    LIMIT ?
                )
            """,
                (MAX_HISTORY,),
            )

            conn.commit()

    def load_history(self):

        for item in self.history_tree.get_children():
            self.history_tree.delete(item)

        with sqlite3.connect(DB_FILE) as conn:

            rows = conn.execute(
                """
                SELECT
                    ip,
                    port,
                    status,
                    check_time
                FROM history
                ORDER BY id DESC
                LIMIT ?
            """,
                (MAX_HISTORY,),
            ).fetchall()

        for row in rows:

            ip, port, status, check_time = row

            self.history_tree.insert(
                "", "end", values=(ip, port, status, check_time), tags=(status,)
            )

    def clear_history(self):

        # 指定主窗口为父窗口
        confirm = messagebox.askyesno(
            "确认删除",
            "确定要删除全部历史记录吗？\n\n此操作不可恢复。",
            parent=self.root,
        )

        if not confirm:
            return

        with sqlite3.connect(DB_FILE) as conn:

            conn.execute("DELETE FROM history")
            conn.commit()

        self.load_history()

        messagebox.showinfo("提示", "历史记录已全部删除。", parent=self.root)

    # ========================================================
    # 界面变量
    # ========================================================

    def create_variables(self):

        self.public_ipv4_var = tk.StringVar(value="正在获取...")

        self.public_ipv6_var = tk.StringVar(value="正在获取...")

        self.target_var = tk.StringVar()

        self.ports_var = tk.StringVar(value="80,443,8080")

        self.timeout_var = tk.StringVar(value="3")

        self.family_var = tk.StringVar(value="自动")

    # ========================================================
    # 创建界面
    # ========================================================

    def build_ui(self):

        # ----------------------------------------------------
        # 公网 IP 地址区域
        # ----------------------------------------------------

        public_frame = ttk.LabelFrame(self.root, text="本机公网 IP 地址")

        public_frame.pack(fill="x", padx=12, pady=(12, 8))

        # IPv4
        ipv4_frame = ttk.Frame(public_frame)

        ipv4_frame.pack(fill="x", padx=10, pady=(8, 3))

        ttk.Label(ipv4_frame, text="公网 IPv4：", width=12).pack(side="left")

        self.ipv4_entry = ttk.Entry(
            ipv4_frame, textvariable=self.public_ipv4_var, state="readonly"
        )

        self.ipv4_entry.pack(side="left", fill="x", expand=True)

        # IPv6
        ipv6_frame = ttk.Frame(public_frame)

        ipv6_frame.pack(fill="x", padx=10, pady=3)

        ttk.Label(ipv6_frame, text="公网 IPv6：", width=12).pack(side="left")

        self.ipv6_entry = ttk.Entry(
            ipv6_frame, textvariable=self.public_ipv6_var, state="readonly"
        )

        self.ipv6_entry.pack(side="left", fill="x", expand=True)

        # 刷新按钮
        public_button_frame = ttk.Frame(public_frame)

        public_button_frame.pack(fill="x", padx=10, pady=(5, 10))

        self.refresh_button = ttk.Button(
            public_button_frame, text="刷新公网IP", command=self.refresh_public_ips
        )

        self.refresh_button.pack(side="right")

        # ----------------------------------------------------
        # 端口检测设置区域
        # ----------------------------------------------------

        setting_frame = ttk.LabelFrame(self.root, text="端口检测")

        setting_frame.pack(fill="x", padx=12, pady=8)

        setting_frame.columnconfigure(1, weight=1)

        # IP地址 / 域名
        ttk.Label(setting_frame, text="IP地址 / 域名：").grid(
            row=0, column=0, padx=10, pady=12, sticky="w"
        )

        self.target_entry = ttk.Entry(setting_frame, textvariable=self.target_var)

        self.target_entry.grid(row=0, column=1, padx=5, pady=12, sticky="ew")

        # IP协议
        ttk.Label(setting_frame, text="IP协议：").grid(
            row=0, column=2, padx=(10, 5), pady=12
        )

        self.family_combo = ttk.Combobox(
            setting_frame,
            textvariable=self.family_var,
            values=["自动", "IPv4", "IPv6"],
            state="readonly",
            width=12,
        )

        self.family_combo.grid(row=0, column=3, padx=(5, 15), pady=12)

        # 端口
        ttk.Label(setting_frame, text="端口：").grid(
            row=1, column=0, padx=10, pady=8, sticky="w"
        )

        self.ports_entry = ttk.Entry(setting_frame, textvariable=self.ports_var)

        self.ports_entry.grid(row=1, column=1, padx=5, pady=8, sticky="ew")

        # 超时时间
        ttk.Label(setting_frame, text="超时（秒）：").grid(
            row=1, column=2, padx=(10, 5), pady=8
        )

        self.timeout_entry = ttk.Entry(
            setting_frame, textvariable=self.timeout_var, width=12
        )

        self.timeout_entry.grid(row=1, column=3, padx=(5, 15), pady=8)

        # ----------------------------------------------------
        # 开始检测按钮及进度提示
        # ----------------------------------------------------

        action_frame = ttk.Frame(self.root)

        action_frame.pack(fill="x", padx=12, pady=4)

        self.start_button = ttk.Button(
            action_frame, text="开始检测", command=self.start_scan
        )

        self.start_button.pack(side="left")

        # 初始不显示文字，但保留提示区域
        self.progress_label = ttk.Label(action_frame, text="")

        self.progress_label.pack(side="left", padx=15)

        # ----------------------------------------------------
        # 实时检测结果
        # ----------------------------------------------------

        result_frame = ttk.LabelFrame(self.root, text="检测结果")

        result_frame.pack(fill="both", expand=True, padx=12, pady=8)

        result_container = ttk.Frame(result_frame)

        result_container.pack(fill="both", expand=True, padx=8, pady=8)

        result_columns = ("ip", "port", "status", "detail")

        self.result_tree = ttk.Treeview(
            result_container, columns=result_columns, show="headings", height=8
        )

        self.result_tree.heading("ip", text="IP地址")

        self.result_tree.heading("port", text="端口")

        self.result_tree.heading("status", text="状态")

        self.result_tree.heading("detail", text="说明")

        # IP列
        self.result_tree.column(
            "ip", width=300, minwidth=180, stretch=False, anchor="center"
        )

        # 端口列
        self.result_tree.column(
            "port", width=80, minwidth=70, stretch=False, anchor="center"
        )

        # 状态列
        self.result_tree.column(
            "status", width=90, minwidth=80, stretch=False, anchor="center"
        )

        # 说明列
        self.result_tree.column(
            "detail", width=220, minwidth=150, stretch=False, anchor="center"
        )

        result_v_scroll = ttk.Scrollbar(
            result_container, orient="vertical", command=self.result_tree.yview
        )

        result_h_scroll = ttk.Scrollbar(
            result_container, orient="horizontal", command=self.result_tree.xview
        )

        self.result_tree.configure(
            yscrollcommand=result_v_scroll.set, xscrollcommand=result_h_scroll.set
        )

        self.result_tree.grid(row=0, column=0, sticky="nsew")

        result_v_scroll.grid(row=0, column=1, sticky="ns")

        result_h_scroll.grid(row=1, column=0, sticky="ew")

        result_container.rowconfigure(0, weight=1)

        result_container.columnconfigure(0, weight=1)

        # 实时结果颜色
        self.result_tree.tag_configure("开放", foreground="green")

        self.result_tree.tag_configure("关闭", foreground="red")

        self.result_tree.tag_configure("超时", foreground="#ff8800")

        self.result_tree.tag_configure("失败", foreground="gray")

        # ----------------------------------------------------
        # 历史记录标题行
        # ----------------------------------------------------

        history_title_frame = ttk.Frame(self.root)

        history_title_frame.pack(fill="x", padx=12, pady=(8, 4))

        ttk.Label(
            history_title_frame, text="历史记录", font=("TkDefaultFont", 10, "bold")
        ).pack(side="left")

        self.clear_history_button = ttk.Button(
            history_title_frame, text="删除全部", command=self.clear_history
        )

        self.clear_history_button.pack(side="right")

        # ----------------------------------------------------
        # 历史记录表格
        # ----------------------------------------------------

        history_frame = ttk.Frame(self.root)

        history_frame.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        history_columns = ("ip", "port", "status", "time")

        self.history_tree = ttk.Treeview(
            history_frame,
            columns=history_columns,
            show="headings",
            height=7,
            selectmode="none",
        )

        self.history_tree.heading("ip", text="IP地址")

        self.history_tree.heading("port", text="端口")

        self.history_tree.heading("status", text="状态")

        self.history_tree.heading("time", text="检测时间")

        self.history_tree.column(
            "ip", width=300, minwidth=180, stretch=False, anchor="center"
        )

        self.history_tree.column(
            "port", width=90, minwidth=70, stretch=False, anchor="center"
        )

        self.history_tree.column(
            "status", width=100, minwidth=80, stretch=False, anchor="center"
        )

        self.history_tree.column(
            "time", width=190, minwidth=150, stretch=False, anchor="center"
        )

        history_v_scroll = ttk.Scrollbar(
            history_frame, orient="vertical", command=self.history_tree.yview
        )

        history_h_scroll = ttk.Scrollbar(
            history_frame, orient="horizontal", command=self.history_tree.xview
        )

        self.history_tree.configure(
            yscrollcommand=history_v_scroll.set, xscrollcommand=history_h_scroll.set
        )

        self.history_tree.grid(row=0, column=0, sticky="nsew")

        history_v_scroll.grid(row=0, column=1, sticky="ns")

        history_h_scroll.grid(row=1, column=0, sticky="ew")

        history_frame.rowconfigure(0, weight=1)

        history_frame.columnconfigure(0, weight=1)

        # 历史记录颜色
        self.history_tree.tag_configure("开放", foreground="green")

        self.history_tree.tag_configure("关闭", foreground="red")

        self.history_tree.tag_configure("超时", foreground="#ff8800")

        self.history_tree.tag_configure("失败", foreground="gray")

    # ========================================================
    # 公网 IP 查询
    # ========================================================

    def get_public_ip(self, url):

        request = urllib.request.Request(
            url, headers={"User-Agent": "Python-Port-Checker/1.0"}
        )

        with urllib.request.urlopen(request, timeout=10) as response:

            ip = response.read().decode("utf-8").strip()

        return str(ipaddress.ip_address(ip))

    def refresh_public_ips(self):

        if self.public_ip_refreshing:
            return

        self.public_ip_refreshing = True
        self.public_ip_remaining = 2

        self.public_ipv4_var.set("正在获取...")
        self.public_ipv6_var.set("正在获取...")

        self.refresh_button.config(state="disabled")

        def worker():

            for version, url in [("ipv4", IPV4_API), ("ipv6", IPV6_API)]:

                try:

                    ip = self.get_public_ip(url)

                    address = ipaddress.ip_address(ip)

                    if version == "ipv4" and address.version != 4:
                        raise ValueError("返回的不是 IPv4 地址")

                    if version == "ipv6" and address.version != 6:
                        raise ValueError("返回的不是 IPv6 地址")

                    self.task_queue.put(("public_ip", version, ip))

                except Exception as e:

                    self.task_queue.put(("public_ip", version, "获取失败：" + str(e)))

                finally:

                    self.task_queue.put(("public_ip_done",))

        threading.Thread(target=worker, daemon=True).start()

    # ========================================================
    # 端口解析
    # ========================================================

    def parse_ports(self, text):

        ports = set()

        try:

            parts = text.replace("，", ",").split(",")

            for part in parts:

                part = part.strip()

                if not part:
                    continue

                # 端口范围
                if "-" in part:

                    start, end = part.split("-", 1)

                    start = int(start.strip())
                    end = int(end.strip())

                    if start > end:
                        start, end = end, start

                    if start < 1 or end > 65535:

                        raise ValueError("端口范围必须在 1-65535 之间")

                    ports.update(range(start, end + 1))

                # 单个端口
                else:

                    port = int(part)

                    if port < 1 or port > 65535:

                        raise ValueError("端口必须在 1-65535 之间")

                    ports.add(port)

            if not ports:

                raise ValueError("请至少输入一个端口")

            return sorted(ports)

        except ValueError as e:

            raise ValueError("端口格式错误：" + str(e))

    # ========================================================
    # IP / 域名解析
    # ========================================================

    def resolve_target(self, target, family):

        if family == "IPv4":

            socket_family = socket.AF_INET

        elif family == "IPv6":

            socket_family = socket.AF_INET6

        else:

            socket_family = socket.AF_UNSPEC

        # 首先判断输入是否为 IP 地址
        try:

            address = ipaddress.ip_address(target)

            if socket_family == socket.AF_INET and address.version != 4:

                raise ValueError("输入的是 IPv6 地址，但选择了 IPv4")

            if socket_family == socket.AF_INET6 and address.version != 6:

                raise ValueError("输入的是 IPv4 地址，但选择了 IPv6")

            return [str(address)]

        except ValueError:

            # 如果是合法 IP 地址但协议不匹配，
            # 不应该继续尝试域名解析
            try:

                address = ipaddress.ip_address(target)

            except ValueError:

                address = None

            if address is not None:

                if socket_family == socket.AF_INET and address.version != 4:

                    raise ValueError("输入的是 IPv6 地址，但选择了 IPv4")

                if socket_family == socket.AF_INET6 and address.version != 6:

                    raise ValueError("输入的是 IPv4 地址，但选择了 IPv6")

                return [str(address)]

        # 域名解析
        try:

            results = socket.getaddrinfo(
                target, None, socket_family, socket.SOCK_STREAM
            )

            addresses = []

            for item in results:

                ip = item[4][0]

                if "%" in ip:
                    ip = ip.split("%", 1)[0]

                if ip not in addresses:
                    addresses.append(ip)

            if not addresses:

                raise ValueError("没有解析到可用 IP 地址")

            return addresses

        except socket.gaierror as e:

            raise ValueError("域名解析失败：" + str(e))

    # ========================================================
    # TCP 端口检测
    # ========================================================

    def check_port(self, ip, port, timeout):

        try:

            address = ipaddress.ip_address(ip)

            if address.version == 4:

                family = socket.AF_INET

            else:

                family = socket.AF_INET6

            sock = socket.socket(family, socket.SOCK_STREAM)

            sock.settimeout(timeout)

            try:

                if family == socket.AF_INET6:

                    result = sock.connect_ex((ip, port, 0, 0))

                else:

                    result = sock.connect_ex((ip, port))

                if result == 0:

                    return ("开放", "TCP 连接成功")

                return ("关闭", "连接被拒绝或不可达")

            finally:

                sock.close()

        except socket.timeout:

            return ("超时", "连接超时")

        except OSError as e:

            if isinstance(e, TimeoutError):

                return ("超时", "连接超时")

            return ("关闭", str(e))

        except Exception as e:

            return ("失败", str(e))

    # ========================================================
    # 开始检测
    # ========================================================

    def start_scan(self):

        if self.scan_running:
            return

        target = self.target_var.get().strip()
        ports_text = self.ports_var.get().strip()
        family = self.family_var.get()

        if not target:

            messagebox.showwarning("提示", "请输入 IP 地址或域名。", parent=self.root)

            return

        # 验证端口
        try:

            ports = self.parse_ports(ports_text)

            timeout = float(self.timeout_var.get())

            if timeout <= 0:

                raise ValueError("超时时间必须大于 0")

        except ValueError as e:

            messagebox.showwarning("输入错误", str(e), parent=self.root)

            return

        # 开始检测
        self.scan_running = True

        self.completed = 0
        self.total_tasks = 0

        self.start_button.config(state="disabled")

        self.target_entry.config(state="disabled")

        self.ports_entry.config(state="disabled")

        self.timeout_entry.config(state="disabled")

        self.family_combo.config(state="disabled")

        # 清空实时结果
        for item in self.result_tree.get_children():

            self.result_tree.delete(item)

        self.progress_label.config(text="正在解析目标地址...")

        threading.Thread(
            target=self.scan_worker, args=(target, ports, family, timeout), daemon=True
        ).start()

    # ========================================================
    # 后台检测线程
    # ========================================================

    def scan_worker(self, target, ports, family, timeout):

        try:

            # 解析目标 IP
            addresses = self.resolve_target(target, family)

            total = len(addresses) * len(ports)

            self.task_queue.put(("scan_info", len(addresses), total))

            # 创建检测任务
            with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:

                futures = {}

                for ip in addresses:

                    for port in ports:

                        future = executor.submit(self.check_port, ip, port, timeout)

                        futures[future] = (ip, port)

                completed = 0

                # 按照任务完成顺序收集结果
                for future in as_completed(futures):

                    ip, port = futures[future]

                    try:

                        status, detail = future.result()

                    except Exception as e:

                        status = "失败"
                        detail = str(e)

                    completed += 1

                    self.task_queue.put(
                        ("scan_result", ip, port, status, detail, completed, total)
                    )

            # 全部检测结束
            self.task_queue.put(("scan_finished",))

        except Exception as e:

            self.task_queue.put(("scan_error", str(e)))

    # ========================================================
    # 恢复检测界面
    # ========================================================

    def restore_scan_ui(self):

        self.scan_running = False

        self.start_button.config(state="normal")

        self.target_entry.config(state="normal")

        self.ports_entry.config(state="normal")

        self.timeout_entry.config(state="normal")

        self.family_combo.config(state="readonly")

    # ========================================================
    # 后台消息处理
    # ========================================================

    def process_queue(self):

        try:

            while True:

                data = self.task_queue.get_nowait()

                event = data[0]

                # ------------------------------------------------
                # 公网 IP 查询结果
                # ------------------------------------------------

                if event == "public_ip":

                    _, version, ip = data

                    if version == "ipv4":

                        self.public_ipv4_var.set(ip)

                    else:

                        self.public_ipv6_var.set(ip)

                elif event == "public_ip_done":

                    self.public_ip_remaining -= 1

                    if self.public_ip_remaining <= 0:

                        self.public_ip_refreshing = False

                        self.refresh_button.config(state="normal")

                # ------------------------------------------------
                # 检测任务初始化
                # ------------------------------------------------

                elif event == "scan_info":

                    _, address_count, total = data

                    self.total_tasks = total
                    self.completed = 0

                    self.progress_label.config(
                        text=(
                            f"已解析到 {address_count} 个 IP，"
                            f"共检测 {total} 个端口..."
                        )
                    )

                # ------------------------------------------------
                # 单项检测结果
                # ------------------------------------------------

                elif event == "scan_result":

                    _, ip, port, status, detail, completed, total = data

                    self.completed = completed

                    # 更新实时结果
                    self.result_tree.insert(
                        "", "end", values=(ip, port, status, detail), tags=(status,)
                    )

                    # 保存历史记录
                    self.save_history(ip, port, status)

                    # 更新进度
                    self.progress_label.config(
                        text=(f"检测进度：" f"{completed}/{total}")
                    )

                    # 更新历史列表
                    self.load_history()

                # ------------------------------------------------
                # 检测完成
                # ------------------------------------------------

                elif event == "scan_finished":

                    self.restore_scan_ui()

                    # 保留原始版本的完成数量提示
                    self.progress_label.config(
                        text=(f"检测完成，共完成 " f"{self.completed} 项")
                    )

                # ------------------------------------------------
                # 检测异常
                # ------------------------------------------------

                elif event == "scan_error":

                    _, error = data

                    self.restore_scan_ui()

                    self.progress_label.config(text="检测失败。")

                    messagebox.showerror("检测错误", error, parent=self.root)

        except queue.Empty:

            pass

        # 继续处理队列
        self.root.after(100, self.process_queue)


# ============================================================
# 程序入口
# ============================================================

if __name__ == "__main__":

    root = tk.Tk()

    app = PortCheckerApp(root)

    root.mainloop()
