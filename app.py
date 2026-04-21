import streamlit as st
from main import run_audit_crew
import tempfile
import os
from dotenv import load_dotenv

load_dotenv()

st.set_page_config(
    page_title="AI Audit Risk Analyzer",
    page_icon="🔍",
    layout="wide"
)

st.title("🔍 AI Audit Risk Analyzer")
st.markdown("**Powered by CrewAI + LangChain + Gemini**")
st.markdown("Upload a business process document and let the AI audit crew analyze it for risks, control gaps, and governance issues.")

st.divider()

uploaded_file = st.file_uploader(
    "Upload your document",
    type=["pdf", "txt"],
    help="Supports PDF and plain text files"
)

if uploaded_file:
    st.success(f"Document uploaded: {uploaded_file.name}")

    if st.button("Run Audit Analysis", type="primary"):
        # save uploaded file to a temp location so langchain can read it
        suffix = ".pdf" if uploaded_file.name.endswith(".pdf") else ".txt"
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(uploaded_file.read())
            tmp_path = tmp.name

        with st.spinner("Audit crew is analyzing your document... this may take a minute."):
            try:
                result = run_audit_crew(tmp_path)
                st.divider()
                st.subheader("Final Audit Report")
                st.markdown(result)
            except Exception as e:
                st.error(f"Something went wrong: {e}")
            finally:
                os.unlink(tmp_path)