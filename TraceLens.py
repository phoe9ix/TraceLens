import harLoader
import urlDetails
import urlPerformanceAnalysis
import samlDecoder
import tkinter as tk
from tkinter import filedialog
import json
from termcolor import colored
import sys
from colorama import init
import harComparator

# Initialize colorama
#ANSI escape codes are special sequences of characters that are embedded in text sent to a terminal or console to control formatting
# init() this heps to transform ANSI codes to windows console color commands

init()


def display_terminal_data(urls, bad_urls):
    """Display extracted URLs or domains in a readable terminal format, then list bad URLs."""
    print(colored("\n*** Extracted Data ***\n", "green"))
    for url in urls:
        if "domain" in url:  # Case for domains
            print(f"Domain: {url['domain']}")
        elif "url" in url:  # Case for full URLs
            print(f"\nURL: {url['url']}")
            print(f"Status Code: {url.get('status_code', 'N/A')}")
            if url.get("post_data"):
                print(f"Post Data: {url['post_data']}")
            if url.get('rserver'):
                print(f"Remote Add: {url['rserver']}")
            if url.get('Server'):
                print(f"Server: {url['Server']}\n")
            if url.get("timings"):
                print("Timings:")
                for timing, value in url.get("timings", {}).items():
                    print(f"  {timing.capitalize()}: {value} ms")
            if url.get('total_time'):
                    print(f"Total Time: {url['total_time']}\n")
        print("-" * 50)

    # Always show the bad URLs section at the end (as you requested to keep this behavior)
    print(colored("\n*** URLs with Errors (4xx / 5xx) ***\n", "red"))
    for bad_url in bad_urls:
        if bad_url['status_code'] != 307:
            print(f"URL: {bad_url['url']}")
            print(f"Status Code: {bad_url['status_code']}")
            print("-" * 50)

def bad_url_dekhbu(bad_urls):
    """Display bad URLs (4xx/5xx/307) with Server details."""

    if not bad_urls:
        print(colored("No bad URLs (4xx/5xx) or Redirects found in this trace.", "yellow"))
        return

    print(colored("\n=== Bad URLs (4xx/5xx) or Redirect (307) ===\n", "red"))

    for bad_url in bad_urls:
        url = bad_url.get("url", "N/A")
        status = bad_url.get("status_code", "N/A")
        server = bad_url.get("Server", "NA")
        remote_ip = bad_url.get("rserver", "NA")

        # Redirects (307)
        if status == 307:
            print(f"{colored('URL:', 'cyan')} {url}")
            print(f"{colored('Status Code:', 'cyan')} {status}")
        else:
            print(f"{colored('URL:', 'red')} {url}")
            print(f"{colored('Status Code:', 'red')} {status}")

        print(f"{colored('Server:', 'green')} {server}")
        print(f"{colored('Remote IP:', 'green')} {remote_ip}")
        print("-" * 50)

    print(colored(f"Total bad URLs: {len(bad_urls)}", "green"))

def export_to_text(file_name, data):
    """Export urls to a text file."""
    with open(file_name, "w", encoding="utf-8") as f:
        for item in data:
            if "domain" in item:
                f.write(item["domain"] + "\n")
            elif "url" in item:
                f.write(f"URL: {item['url']}\nStatus Code: {item.get('status_code', 'N/A')}\n")
                if item.get('rserver'):
                    f.write(f"Remote Add: {item['rserver']}\n")
                if item.get('Server'):
                    f.write(f"Server: {item['Server']}\n")
                if item.get("post_data"):
                    f.write(f"Post Data: {item['post_data']}\n")
                if item.get("timings"):
                    f.write(f"Timings: {item['timings']}\n")
                if item.get("total_time"):
                    f.write(f"Time: {item['total_time']}\n\n")
    print(colored(f"Data successfully exported to {file_name}", "green"))

def export_bad_urls_to_text(file_name, bad_urls): # Not using this as part of first build, will see if need to add in future its causing extra delay for the exe in general 

    with open(file_name, "w", encoding="utf-8") as f:
        # Go through each bad URL item in the list to get the 'url' and 'status_code' values
        for item in bad_urls:
            # If the key is missing, i am using  a default value in this case NA
            url = item.get("url", "") #usign empty string if url is not present in dictionalry for bad_urls
            status_code = item.get("status_code", "N/A")

            # Build a simple text line for this entry and wrapping all in a single string so that we can append to file
            line = "URL: " + str(url) + ", Status Code: " + str(status_code) + "\n"

            # Write the line to the file
            f.write(line)

    # Let the user know it worked
    print(colored("Bad URLs successfully exported to " + file_name, "green"))
    
def display_performance_data(performance_data):
    """Display URL performance data in a beautified format with additional details."""
    if not performance_data:
        print("No matching results found for performance analysis.")
        return

    print("\033[92m--- URL Performance Analysis Results ---\033[0m")
    print("=" * 50)

    for data in performance_data:
        print(colored(f"URL: {data.get('url', 'N/A')}", "red"))
        print(colored(f"Status Code: {data.get('status_code', 'N/A')}", "green"))
        print("\033[92mDetails:\033[0m")
        print(f"\tServer: {data.get('server', 'N/A')}")
        print(f"\tRemote Address: {data.get('remote_address', 'N/A')}")
        print(f"\tRedirected URL: {data.get('redirect_url', 'N/A')}")
        print(f"\tAccepted Encoding: {data.get('accept_encoding', 'N/A')}")
        print(f"\tUser-Agent: {data.get('user_agent', 'N/A')}")

        print("\n\033[92mPerformance Timings:\033[0m")
        timings = data.get("timings", {})
        print(f"\tBlocked: {timings.get('blocked', 'N/A')} ms")
        print(f"\tDNS lookup: {timings.get('dns', 'N/A')} ms")
        print(f"\tSsl: {timings.get('ssl', 'N/A')} ms")
        print(f"\tConnect: {timings.get('connect', 'N/A')} ms")
        print(f"\tSend: {timings.get('send', 'N/A')} ms")
        print(f"\tWait: {timings.get('wait', 'N/A')} ms")
        print(f"\tReceive: {timings.get('receive', 'N/A')} ms")

        print(colored(f"\nTotal Time: {harComparator.format_time(data.get('total_time', 'N/A'))}", "red"))
        print("-" * 50)

def ask_to_continue():
    """
    Ask the user if they want to continue.
    Returns True to continue, False to quit (if 'q' or 'Q' is entered).
    """
    user_input = input("\nPress any key to continue, or press 'Q' to quit: ").strip().lower()
    return user_input != 'q'

def main_menu():
    """
    Display the main menu for the HAR Analyzer and SAML Decoder Project.
    Includes a header with a welcome message and feedback details.
    """
    # Main menu options
    menu = (
        "\n======================= Main Menu ========================\n"
        "\n"
        "1) Extract Domains or Complete URLs in the trace file and Print\n"
        "\n" 
        "2) Export the total URLs from this trace file\n"
        "\n"
        "3) View URLs with errors (4xx/5xx) or Temporary Redirect \n"
        "\n"
        "4) Perform analysis for a URL, domain, or keyword available in the trace file\n"
        "\n"
        "5) Decode SAML Req-Response\n"
        "\n"
        "6) Compare HAR files (Working vs Non-Working)\n"
        "\n"
        "7) Exit Program\n"
        "\n=========================================================\n"
    )
    print(colored(menu, "green", attrs=["bold"]))  # Bold green styling for the menu

##############==================  Main ====================#############
if __name__ == "__main__":
    try:
        # Initialize Tkinter root (only for file dialogs; no main window)
        tk_root = tk.Tk()
        tk_root.withdraw()
        # Header with welcome message and feedback details
        header = (
            "------------------------------------------------------------\n"
            " Welcome to TraceLens v1.0 - HAR and SAML helper tool\n"
            " For feedback or queries, you can reach out to- Avinash Arya\n"
            "------------------------------------------------------------\n"
        )
        print(colored(header, "cyan", attrs=["bold"]))
        
        # File dialog for HAR file selection
        har_file_path = filedialog.askopenfilename(
            title="Select HAR File",
            filetypes=[("HAR files", "*.har"), ("All files", "*.*")]
        )
        # print(har_file_path)

        if not har_file_path:
            print("\nNo file selected. Exiting.")
            sys.exit(0)

        # Load HAR data
        har_data = harLoader.load_har(har_file_path)

        # Pre-compute commonly used lists
        full_urls = urlDetails.extract_urls(har_data, extract_domains=False)
        bad_urls = urlDetails.highlight_bad_status(full_urls)
        domain_list = urlDetails.extract_urls(har_data, extract_domains=True)

        # Main loop
        while True:
            main_menu()
            choice = input("Select an option (1-7): ").strip()

            if choice == "1":
                # Extract Domains or Complete URLs and Print (keeps showing bad URLs at the end)
                sub = input("\nType 'D' to print domains only, or 'U' to print full URLs: ").strip().lower()
                if sub == 'd':
                    display_terminal_data(domain_list, bad_urls)
                    print(colored(f"\nTotal domains: {len(domain_list)}", "green"))
                elif sub == 'u':
                    display_terminal_data(full_urls, bad_urls)
                    print(colored(f"\nTotal URLs: {len(full_urls)}", "green"))
                else:
                    print(colored("Invalid selection. Returning to main menu.", "red"))

                if not ask_to_continue():
                    break

            elif choice == "2":
                # Export ALL URLs
                print(colored("If input is stuck - Check background tabs for the filedailog box to give export file Name","red"))
                file_name = filedialog.asksaveasfilename(
                    title="Save Extracted URLs",
                    defaultextension=".txt",
                    filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")]
                )
                if file_name:
                    export_to_text(file_name, full_urls)
                    print(colored(f"Total URLs exported: {len(full_urls)}", "green"))
                else:
                    print(colored("File name not provided. Export skipped.", "red"))

                if not ask_to_continue():
                    break
                
            elif choice == "3":
                # View only bad URLs (4xx/5xx)
                bad_url_dekhbu(bad_urls)
                if not ask_to_continue():
                    break

            elif choice == "4":
                # Perform Performance Analysis for URL/Domain
                while True:
                    target_keyword = input(
                        "\nEnter a keyword, domain, or URL for performance analysis (or press Enter to go back to Main Menu): "
                    ).strip()
                    if not target_keyword:
                        # User pressed Enter with no input -> go back to main menu
                        print(colored("Returning to Main Menu...", "yellow"))
                        break

                    # Run analysis directly (no initial yes/no gate)
                    # change 
                    
                    performance_data = urlPerformanceAnalysis.analyze_performance(har_data, target_keyword)
                    performance_data_sorted = sorted(
                        performance_data, key=lambda x: x.get("status_code", 0)
                    )
                    display_performance_data(performance_data_sorted)

                    # Ask to analyze another
                    repeat_choice = input("\nAnalyze another? Type 'yes' to continue or press any other key to stop: ").strip().lower()
                    if repeat_choice != "yes":
                        print(colored("Exiting performance analysis...", "green"))
                        break

                if not ask_to_continue():
                    break

            elif choice == "5":
                # Decode SAML Responses
                saml_values = samlDecoder.detect_saml(har_data)
                decoded_items = []  # List containing {"xml": xml_text, "fields": dict} for each SAML

                # Step 1: Decode and Parse SAML Response
                for raw in saml_values:
                    # Optional: Preview the first 120 characters of raw data for debugging
                    # print(f"Preview: {raw[:120] if isinstance(raw, str) else repr(raw[:120])}")
                    try:
                        xml_text = samlDecoder.decode_saml(raw)
                        fields = samlDecoder.parse_saml_xml(xml_text)
                        decoded_items.append({"xml": xml_text, "fields": fields})
                    except Exception as e:
                        print(colored(f"Failed to decode SAML response: {e}", "red"))

                # Step 2: Handle cases where no SAML responses are detected
                if not decoded_items:
                    print(colored("No SAML responses detected.", "yellow"))
                else:
                    # Step 3: Ask user how they want to display the decoded SAML response
                    print(colored("\nChoose SAML display format:", "green"))
                    print("1) Pretty XML")
                    print("2) Key fields (Issuer, Audience, NameID, NotOnOrAfter, Attributes)")
                    print("3) Both")
                    display_choice = input("Enter 1/2/3 (default: 3): ").strip() or "3"
                    if display_choice not in ("1", "2", "3"):
                        display_choice = "3"  # Default to "Both" for invalid inputs

                    # Step 4: Process and display each SAML response
                    print(colored("\n*** Decoded SAML Responses ***", "green"))
                    for i, item in enumerate(decoded_items, start=1):
                        print(colored(f"\nSAML [{i}]:", "cyan"))

                        if display_choice == "1":
                            # Option 1: Pretty XML only
                            pretty_xml = samlDecoder.pretty_print_xml(item["xml"])
                            print(pretty_xml)

                        elif display_choice == "2":
                            # Option 2: Key fields + attributes only
                            key_fields = samlDecoder.extract_key_fields_readable(item["fields"])
                            print(colored(key_fields,"green"))

                        else:
                            # Option 3: Both Pretty XML and Key Fields + Attributes (default choice)
                            # Pretty XML
                            pretty_xml = samlDecoder.pretty_print_xml(item["xml"])
                            print(pretty_xml)

                            # Key Fields (including attributes)
                            key_fields = samlDecoder.extract_key_fields_readable(item["fields"])
                            print(colored(key_fields,"green"))

                # Step 5: Prompt user to continue or exit
                if not ask_to_continue():
                    break
            elif choice == "6":
                print(colored("\nSelect NON-WORKING HAR file", "cyan"))
                bad_har_path = filedialog.askopenfilename(
                    title="Select NON-WORKING HAR File",
                    filetypes=[("HAR files", "*.har"), ("All files", "*.*")]
                )
                if not bad_har_path:
                    print(colored("No file selected. Returning to menu.", "red"))
                    continue
                bad_har_data = harLoader.load_har(bad_har_path)
                keyword = input(
                    "\nEnter URL or keyword to compare (press Enter for summary only): "
                ).strip()
                harComparator.compare_hars(
                    har_data,
                    bad_har_data,
                    keyword if keyword else None
                )
                if not ask_to_continue():
                    break

            elif choice == "7":
                print(colored("\nAll tasks are completed.", "green"))
                print(colored("Mission Accomplished , Adios","green"))
                break

            else:
                print(colored("Invalid option. Please select 1-6.", "red"))

        sys.exit(0)

    except KeyboardInterrupt:
        print("\nProgram interrupted by user (Ctrl+C). Exiting...")
        sys.exit(0)
    except FileNotFoundError:
        print("The selected file could not be found. Please select a valid HAR file.")
        sys.exit(1)
    except json.JSONDecodeError:
        print("Failed to parse the HAR file.")
        sys.exit(1)
    except Exception as e:
        print(f"An unexpected error occurred: {e}")
        sys.exit(1)