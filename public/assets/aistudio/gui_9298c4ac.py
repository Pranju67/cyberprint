import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import customtkinter as ctk
import csv
import json
from openpyxl import load_workbook, Workbook

from main import validate_ioc, investigate_ioc, generate_report

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("green")

BG = "#07111B"
PANEL = "#101D2A"
PANEL2 = "#142433"
GREEN = "#00FF9C"
TEXT = "#E5F2FF"
MUTED = "#8CA3B8"
RED = "#FF4D6D"
YELLOW = "#FFD166"
CYAN = "#00D9FF"


def continent_for(vt):
    if vt.get("continent"):
        return vt["continent"]
    return {
        "US": "NA", "CA": "NA", "MX": "NA",
        "GB": "EU", "DE": "EU", "FR": "EU", "IT": "EU", "ES": "EU",
        "IN": "AS", "CN": "AS", "JP": "AS", "SG": "AS", "KR": "AS",
        "AU": "OC", "NZ": "OC",
        "BR": "SA", "AR": "SA", "CL": "SA",
        "ZA": "AF", "NG": "AF", "EG": "AF",
    }.get(str(vt.get("country", "")).upper(), "N/A")


class IOCApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("IOC Intelligence Platform")
        self.geometry("1180x780")
        self.minsize(1020, 680)
        self.configure(fg_color=BG)
        self.history_file = os.path.join("reports", "history.json")
        os.makedirs("reports", exist_ok=True)
        self.history = self.load_history()
        self.current_results = []
        self.busy = False
        self.build_shell()
        self.show_page("Investigation")

    def build_shell(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.sidebar = ctk.CTkFrame(self, width=220, corner_radius=0, fg_color="#091722")
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)
        ctk.CTkLabel(self.sidebar, text="◈  CYBERINT", font=("Consolas", 24, "bold"), text_color=GREEN).pack(pady=(28, 8))
        ctk.CTkLabel(self.sidebar, text="IOC INTELLIGENCE", font=("Consolas", 12), text_color=MUTED).pack(pady=(0, 32))
        self.nav_buttons = {}
        for page in ("Investigation", "Bulk Analysis", "Dashboard", "History"):
            btn = ctk.CTkButton(
                self.sidebar, text=page, anchor="w", height=42,
                fg_color="transparent", hover_color=PANEL2, text_color=TEXT,
                command=lambda p=page: self.show_page(p)
            )
            btn.pack(fill="x", padx=15, pady=5)
            self.nav_buttons[page] = btn
        ctk.CTkLabel(self.sidebar, text="Threat Intelligence\nVirusTotal", text_color=MUTED, font=("Arial", 11)).pack(side="bottom", pady=20)
        self.content = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.content.grid(row=0, column=1, sticky="nsew", padx=18, pady=18)
        self.content.grid_columnconfigure(0, weight=1)

    def show_page(self, page):
        for widget in self.content.winfo_children():
            widget.destroy()
        for name, button in self.nav_buttons.items():
            button.configure(fg_color=PANEL2 if name == page else "transparent")
        if page == "Investigation":
            self.page_investigation()
        elif page == "Bulk Analysis":
            self.page_bulk()
        elif page == "Dashboard":
            self.page_dashboard()
        elif page == "History":
            self.page_history()

    def heading(self, title, subtitle=""):
        ctk.CTkLabel(self.content, text=title, font=("Arial", 26, "bold"), text_color=TEXT).grid(row=0, column=0, sticky="w", pady=(4, 2))
        if subtitle:
            ctk.CTkLabel(self.content, text=subtitle, text_color=MUTED).grid(row=1, column=0, sticky="w", pady=(0, 18))

    def page_investigation(self):
        self.heading("IOC Investigation", "Investigate a single IP address, domain, or file hash.")
        card = ctk.CTkFrame(self.content, fg_color=PANEL, corner_radius=12)
        card.grid(row=2, column=0, sticky="ew", pady=5)
        card.grid_columnconfigure(0, weight=1)
        self.single_entry = ctk.CTkEntry(card, height=42, placeholder_text="Enter IP / domain / MD5 / SHA1 / SHA256")
        self.single_entry.grid(row=0, column=0, padx=15, pady=15, sticky="ew")
        ctk.CTkButton(card, text="Investigate", width=140, height=42, command=self.single_start).grid(row=0, column=1, padx=15, pady=15)
        self.single_status = ctk.CTkLabel(self.content, text="Ready", text_color=MUTED)
        self.single_status.grid(row=3, column=0, sticky="w", pady=5)
        self.single_result = ctk.CTkTextbox(self.content, height=420, fg_color=PANEL, text_color=TEXT, font=("Consolas", 12))
        self.single_result.grid(row=4, column=0, sticky="nsew", pady=8)
        self.content.grid_rowconfigure(4, weight=1)

    def single_start(self):
        ioc = self.single_entry.get().strip()
        if not validate_ioc(ioc):
            messagebox.showerror("Invalid IOC", "Please enter a valid IP, domain, or file hash.")
            return
        self.single_status.configure(text="Investigating... API calls may take a few seconds.")
        self.single_result.delete("1.0", "end")
        self.run_thread(lambda: investigate_ioc(ioc), self.single_done)

    def single_done(self, result):
        if result.get("error"):
            self.single_status.configure(text=result["error"])
            self.single_result.insert("end", result["error"])
            return
        self.add_history(result)
        paths = generate_report(result["ioc"], result["ioc_type"], result["virustotal"], result["risk_assessment"])
        result["report_paths"] = paths
        self.single_status.configure(text=f"Finished • {result['risk_assessment']['risk_level']} risk • report saved")
        self.single_result.insert("end", self.format_result(result))

    def format_result(self, result):
        vt, risk = result["virustotal"], result["risk_assessment"]
        lines = [
            "IOC INVESTIGATION SUMMARY", "=" * 55,
            f"IOC: {result['ioc']}", f"Type: {result['ioc_type']}", "",
            "VIRUSTOTAL", "-" * 30,
            f"Malicious detections: {vt.get('malicious', 'N/A')} / {vt.get('total_scans', 'N/A')}",
            f"Detection percentage: {risk.get('vt_malicious_percent', 'N/A')}%",
            f"Suspicious: {vt.get('suspicious', 'N/A')}",
            f"Harmless: {vt.get('harmless', 'N/A')}",
            f"Undetected: {vt.get('undetected', 'N/A')}",
            f"Autonomous System Label: {vt.get('autonomous_system_label', vt.get('as_owner', 'N/A'))}",
            f"Country: {vt.get('country', 'N/A')}",
            f"Continent: {continent_for(vt)}",
            f"VT API status: {vt.get('error', 'OK')}", "",
            "RISK ASSESSMENT", "-" * 30,
            f"Score: {risk.get('risk_score', 'N/A')} / 100",
            f"Level: {risk.get('risk_level')}",
            "Formula: VirusTotal malicious detections / total engines × 100",
        ]
        if result.get("report_paths"):
            lines.extend(["", "Saved reports:", *result["report_paths"]])
        return "\\n".join(map(str, lines))

    def page_bulk(self):
        self.heading("Bulk IOC Analysis", "Upload an Excel file containing an IOC column. Maximum 500 rows.")
        panel = ctk.CTkFrame(self.content, fg_color=PANEL, corner_radius=12)
        panel.grid(row=2, column=0, sticky="ew")
        ctk.CTkLabel(panel, text="Excel format: one column named IOC, IP, Address, Domain, or Hash (or the first column will be used).", text_color=MUTED, wraplength=760).pack(anchor="w", padx=15, pady=(15, 5))
        row = ctk.CTkFrame(panel, fg_color="transparent")
        row.pack(fill="x", padx=15, pady=10)
        ctk.CTkButton(row, text="Import Excel", command=self.import_excel).pack(side="left", padx=(0, 8))
        ctk.CTkButton(row, text="Run Bulk Investigation", command=self.bulk_start).pack(side="left", padx=8)
        ctk.CTkButton(row, text="Export Results (Excel)", command=lambda: self.export_results("xlsx")).pack(side="left", padx=8)
        ctk.CTkButton(row, text="Export Results (CSV)", command=lambda: self.export_results("csv")).pack(side="left", padx=8)
        self.bulk_status = ctk.CTkLabel(self.content, text="No file imported.", text_color=MUTED)
        self.bulk_status.grid(row=3, column=0, sticky="w", pady=10)
        self.bulk_table = ctk.CTkTextbox(self.content, fg_color=PANEL, font=("Consolas", 11))
        self.bulk_table.grid(row=4, column=0, sticky="nsew", pady=8)
        self.content.grid_rowconfigure(4, weight=1)
        self.bulk_iocs = []

    def import_excel(self):
        path = filedialog.askopenfilename(filetypes=[("Excel files", "*.xlsx"), ("All files", "*.*")])
        if not path:
            return
        try:
            workbook = load_workbook(path, read_only=True, data_only=True)
            sheet = workbook.active
            rows = list(sheet.iter_rows(values_only=True))
            workbook.close()
            if not rows:
                raise ValueError("The selected workbook is empty.")
            headers = [str(h).strip().lower() if h is not None else "" for h in rows[0]]
            known = {"ioc", "ip", "address", "domain", "hash", "indicator"}
            col_index = next((i for i, h in enumerate(headers) if h in known), 0)
            has_header = any(h in known for h in headers)
            data_rows = rows[1:] if has_header else rows
            vals = [str(row[col_index]).strip() for row in data_rows
                    if col_index < len(row) and row[col_index] is not None and str(row[col_index]).strip()]
            if len(vals) > 500:
                messagebox.showwarning("Limit", "Only the first 500 IOCs will be imported.")
                vals = vals[:500]
            self.bulk_iocs = vals
            selected_header = headers[col_index] if has_header else "first column"
            self.bulk_status.configure(text=f"Imported {len(vals)} IOC(s) from {os.path.basename(path)}. Selected column: {selected_header}")
            self.bulk_table.delete("1.0", "end")
            self.bulk_table.insert("end", "Imported IOCs:\\n" + "\\n".join(vals))
        except Exception as e:
            messagebox.showerror("Import error", str(e))

    def bulk_start(self):
        if not self.bulk_iocs:
            messagebox.showwarning("No IOCs", "Import an Excel file first.")
            return
        if self.busy:
            return
        self.bulk_status.configure(text="Running bulk investigation. Free API rate limits may apply.")
        self.bulk_table.delete("1.0", "end")
        self.run_thread(self.bulk_worker, self.bulk_done)

    def bulk_worker(self):
        results = []
        for index, ioc in enumerate(self.bulk_iocs, start=1):
            result = investigate_ioc(ioc)
            result["bulk_index"] = index
            results.append(result)
        return results

    def bulk_done(self, results):
        self.current_results = results
        for result in results:
            if not result.get("error"):
                self.add_history(result)
                generate_report(result["ioc"], result["ioc_type"], result["virustotal"], result["risk_assessment"])
        self.bulk_status.configure(text=f"Completed {len(results)} IOC(s). Reports saved under reports folder.")
        self.bulk_table.insert("end", self.results_text(results))

    def results_text(self, results):
        header = "No | IOC | Type | VT Score | VT Engines | VT % | Risk\\n" + "-" * 90 + "\\n"
        rows = []
        for r in results:
            if r.get("error"):
                rows.append(f"{r.get('bulk_index','')} | {r['ioc']} | INVALID | | | | {r['error']}")
                continue
            vt, risk = r["virustotal"], r["risk_assessment"]
            rows.append(
                f"{r.get('bulk_index','')} | {r['ioc']} | {r['ioc_type']} | "
                f"{vt.get('malicious','N/A')} | {vt.get('total_scans','N/A')} | "
                f"{risk.get('vt_malicious_percent','N/A')} | {risk.get('risk_level')}"
            )
        return header + "\\n".join(rows)

    def export_results(self, filetype):
        if not self.current_results:
            messagebox.showwarning("No results", "Run bulk investigation first.")
            return
        ext = ".xlsx" if filetype == "xlsx" else ".csv"
        path = filedialog.asksaveasfilename(
            defaultextension=ext,
            filetypes=[("Excel workbook", "*.xlsx")] if filetype == "xlsx" else [("CSV file", "*.csv")]
        )
        if not path:
            return
        rows = []
        for r in self.current_results:
            vt, risk = r.get("virustotal", {}), r.get("risk_assessment", {})
            rows.append({
                "IOC": r.get("ioc"), "Type": r.get("ioc_type"),
                "Error": r.get("error", vt.get("error", "")),
                "VT Score (Malicious Detections)": vt.get("malicious"),
                "VT Total Engines": vt.get("total_scans"),
                "VT Detection Percentage": risk.get("vt_malicious_percent"),
                "Risk Score (0-100)": risk.get("risk_score"),
                "Risk Level": risk.get("risk_level"),
                "Autonomous System Label": vt.get("autonomous_system_label", vt.get("as_owner")),
                "Country": vt.get("country"), "Continent": continent_for(vt),
            })
        try:
            headers = list(rows[0].keys())
            if filetype == "xlsx":
                workbook = Workbook()
                sheet = workbook.active
                sheet.title = "VirusTotal Results"
                sheet.append(headers)
                for row in rows:
                    sheet.append([row.get(h) for h in headers])
                sheet.freeze_panes = "A2"
                sheet.auto_filter.ref = sheet.dimensions
                for column_cells in sheet.columns:
                    letter = column_cells[0].column_letter
                    max_length = max(len(str(cell.value or "")) for cell in column_cells)
                    sheet.column_dimensions[letter].width = min(max(max_length + 2, 12), 42)
                workbook.save(path)
            else:
                with open(path, "w", newline="", encoding="utf-8-sig") as f:
                    writer = csv.DictWriter(f, fieldnames=headers)
                    writer.writeheader()
                    writer.writerows(rows)
            messagebox.showinfo("Export successful", f"Results saved:\\n{path}")
        except Exception as e:
            messagebox.showerror("Export error", str(e))

    def page_dashboard(self):
        self.heading("Dashboard", "Overview of investigations completed in this application session.")
        cards = ctk.CTkFrame(self.content, fg_color="transparent")
        cards.grid(row=2, column=0, sticky="ew")
        total = len(self.history)
        counts = {level: sum(1 for r in self.history if r.get("risk_assessment", {}).get("risk_level") == level) for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN")}
        for i, (label, value) in enumerate([("Investigated", total), ("Low", counts["LOW"]), ("Medium", counts["MEDIUM"]), ("High", counts["HIGH"]), ("Critical", counts["CRITICAL"])]):
            card = ctk.CTkFrame(cards, fg_color=PANEL, corner_radius=10)
            card.grid(row=0, column=i, padx=5, sticky="ew")
            cards.grid_columnconfigure(i, weight=1)
            ctk.CTkLabel(card, text=str(value), font=("Arial", 25, "bold"), text_color=GREEN if label == "Investigated" else TEXT).pack(padx=20, pady=(12, 2))
            ctk.CTkLabel(card, text=label, text_color=MUTED).pack(padx=20, pady=(0, 12))
        chart_frame = ctk.CTkFrame(self.content, fg_color=PANEL, corner_radius=12)
        chart_frame.grid(row=3, column=0, sticky="nsew", pady=14)
        self.content.grid_rowconfigure(3, weight=1)
        if not self.history:
            ctk.CTkLabel(chart_frame, text="No investigation data yet. Run an IOC investigation first.", text_color=MUTED).pack(pady=45)
            return
        # Native Tk widgets chart: avoids matplotlib/numpy compiled dependencies.
        chart = ctk.CTkFrame(chart_frame, fg_color="transparent")
        chart.pack(fill="both", expand=True, padx=20, pady=20)
        max_count = max(counts.values()) or 1
        bar_colors = {"LOW": "#00C781", "MEDIUM": "#FFD166", "HIGH": "#FF8C42", "CRITICAL": "#FF4D6D", "UNKNOWN": "#8CA3B8"}
        for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"):
            line = ctk.CTkFrame(chart, fg_color="transparent")
            line.pack(fill="x", pady=9)
            ctk.CTkLabel(line, text=level, width=100, anchor="w", text_color=TEXT).pack(side="left")
            width = max(10, int(440 * counts[level] / max_count))
            bar = ctk.CTkFrame(line, width=width, height=24, fg_color=bar_colors[level], corner_radius=5)
            bar.pack(side="left", padx=8)
            bar.pack_propagate(False)
            ctk.CTkLabel(line, text=str(counts[level]), text_color=TEXT).pack(side="left", padx=5)

    def page_history(self):
        self.heading(
            "Investigation History",
            "VirusTotal history in a sortable-style table. Double-click a row to view complete details."
        )
        frame = ctk.CTkFrame(self.content, fg_color=PANEL, corner_radius=12)
        frame.grid(row=2, column=0, sticky="nsew")
        self.content.grid_rowconfigure(2, weight=1)
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        columns = (
            "ioc", "type", "detections", "percentage", "risk_score",
            "risk", "as_label", "country", "continent"
        )
        table = ttk.Treeview(frame, columns=columns, show="headings", height=18)
        self.history_table = table
        headings = {
            "ioc": ("IP / IOC", 150),
            "type": ("Type", 75),
            "detections": ("VT Score", 85),
            "percentage": ("Detection %", 95),
            "risk_score": ("Risk Score", 90),
            "risk": ("Risk Level", 90),
            "as_label": ("Autonomous System Label", 190),
            "country": ("Country", 75),
            "continent": ("Continent", 85),
        }
        for col, (label, width) in headings.items():
            table.heading(col, text=label)
            table.column(col, width=width, minwidth=65, anchor="w", stretch=True)

        yscroll = ttk.Scrollbar(frame, orient="vertical", command=table.yview)
        xscroll = ttk.Scrollbar(frame, orient="horizontal", command=table.xview)
        table.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        table.grid(row=0, column=0, sticky="nsew", padx=(10, 0), pady=(10, 0))
        yscroll.grid(row=0, column=1, sticky="ns", pady=(10, 0), padx=(0, 10))
        xscroll.grid(row=1, column=0, sticky="ew", padx=(10, 0), pady=(0, 10))

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "Treeview", background="#101D2A", foreground="#E5F2FF",
            fieldbackground="#101D2A", rowheight=30, borderwidth=0
        )
        style.configure(
            "Treeview.Heading", background="#142433", foreground="#00FF9C",
            font=("Arial", 10, "bold"), relief="flat"
        )
        style.map("Treeview", background=[("selected", "#245344")],
                  foreground=[("selected", "#FFFFFF")])

        if not self.history:
            table.insert("", "end", values=("No history yet", "", "", "", "", "", "", "", ""))
        else:
            for index, item in enumerate(self.history, start=1):
                vt = item.get("virustotal", {})
                risk = item.get("risk_assessment", {})
                malicious = vt.get("malicious", "N/A")
                total = vt.get("total_scans", "N/A")
                detections = f"{malicious}/{total}" if total != "N/A" else str(malicious)
                percentage = risk.get("vt_malicious_percent")
                percentage = f"{percentage}%" if percentage is not None else "N/A"
                table.insert(
                    "", "end", iid=str(index),
                    values=(
                        item.get("ioc", "Unknown"),
                        item.get("ioc_type", "Unknown"),
                        detections,
                        percentage,
                        risk.get("risk_score", "N/A"),
                        risk.get("risk_level", "UNKNOWN"),
                        vt.get("autonomous_system_label", vt.get("as_owner", "N/A")),
                        vt.get("country", "N/A"),
                        continent_for(vt),
                    )
                )
        table.bind("<Double-1>", self.show_history_details)

    def show_history_details(self, event=None):
        selection = self.history_table.selection()
        if not selection:
            return
        try:
            index = int(selection[0]) - 1
            item = self.history[index]
        except (ValueError, IndexError):
            return
        detail = ctk.CTkToplevel(self)
        detail.title(f"IOC Details - {item.get('ioc', 'Unknown')}")
        detail.geometry("760x600")
        detail.configure(fg_color=BG)
        ctk.CTkLabel(
            detail, text="COMPLETE IOC INVESTIGATION DETAILS",
            font=("Arial", 19, "bold"), text_color=GREEN
        ).pack(anchor="w", padx=18, pady=(18, 8))
        text_box = ctk.CTkTextbox(
            detail, fg_color=PANEL, text_color=TEXT,
            font=("Consolas", 12), wrap="word"
        )
        text_box.pack(fill="both", expand=True, padx=18, pady=(0, 18))
        text_box.insert("end", self.format_result(item))
        text_box.configure(state="disabled")

    def load_history(self):
        try:
            if os.path.exists(self.history_file):
                with open(self.history_file, "r", encoding="utf-8") as file:
                    data = json.load(file)
                    return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            pass
        return []

    def add_history(self, result):
        self.history.insert(0, result)
        try:
            with open(self.history_file, "w", encoding="utf-8") as file:
                json.dump(self.history, file, indent=2, ensure_ascii=False)
        except OSError as exc:
            messagebox.showwarning("History save warning", f"Could not save history: {exc}")

    def run_thread(self, worker, callback):
        if self.busy:
            messagebox.showinfo("Busy", "An investigation is already running.")
            return
        self.busy = True
        def target():
            try:
                result = worker()
            except Exception as e:
                result = {"error": str(e)}
            self.after(0, lambda: self.thread_finish(result, callback))
        threading.Thread(target=target, daemon=True).start()

    def thread_finish(self, result, callback):
        self.busy = False
        callback(result)


if __name__ == "__main__":
    app = IOCApp()
    app.mainloop()
