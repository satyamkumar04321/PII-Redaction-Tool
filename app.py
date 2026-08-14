import os
import sys
import tempfile

from flask import Flask, request, send_file, render_template_string

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from detector import PIIDetector
from redactor import DOCXRedactor

app = Flask(__name__)

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>PII Redaction Tool</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 700px;
            margin: 80px auto;
            padding: 30px;
        }
        h1 {
            margin-bottom: 10px;
        }
        form {
            margin-top: 30px;
            padding: 25px;
            border: 1px solid #ddd;
            border-radius: 10px;
        }
        input, button {
            margin-top: 15px;
            padding: 10px;
        }
        button {
            cursor: pointer;
        }
    </style>
</head>
<body>
    <h1>PII Redaction Tool</h1>
    <p>Upload a DOCX document to detect and replace PII.</p>

    <form method="POST" action="/redact" enctype="multipart/form-data">
        <input type="file" name="document" accept=".docx" required>
        <br>
        <button type="submit">Redact Document</button>
    </form>
</body>
</html>
"""


@app.get("/")
def index():
    return render_template_string(HTML)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/redact")
def redact():
    uploaded_file = request.files.get("document")

    if not uploaded_file or not uploaded_file.filename:
        return "Please upload a DOCX file.", 400

    if not uploaded_file.filename.lower().endswith(".docx"):
        return "Only DOCX files are supported.", 400

    with tempfile.TemporaryDirectory() as temp_dir:
        input_path = os.path.join(temp_dir, "input.docx")
        output_path = os.path.join(temp_dir, "redacted.docx")

        uploaded_file.save(input_path)

        detector = PIIDetector()
        redactor = DOCXRedactor(detector=detector)

        redactor.redact_document(input_path, output_path)

        return send_file(
            output_path,
            as_attachment=True,
            download_name="redacted_document.docx",
            mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)