"""Define LogSentinel's Streamlit navigation."""

import streamlit as st

pages = [
    st.Page("upload_logs.py", title="Upload Logs", default=True),
    st.Page("pages/1_Alerts.py", title="Alerts", url_path="Alerts"),
    st.Page("pages/2_Rule_Config.py", title="Rule Config", url_path="Rule_Config"),
    st.Page("pages/3_Audit_Log.py", title="Audit Log", url_path="Audit_Log"),
]

st.navigation(pages).run()
