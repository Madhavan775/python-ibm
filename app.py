from flask import Flask, render_template, request
from scanner import scan_website, ScanError

app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None
    submitted_url = ""

    if request.method == "POST":
        submitted_url = request.form.get("url", "").strip()

        try:
            result = scan_website(submitted_url)
        except ScanError as exc:
            error = str(exc)
        except Exception:
            # Do not expose internal error details to the browser.
            error = "Something went wrong while scanning. Check the URL and try again."

    return render_template(
        "index.html",
        result=result,
        error=error,
        submitted_url=submitted_url
    )


if __name__ == "__main__":
    # Local development server. Do not expose this demo scanner publicly.
    app.run(debug=True)
