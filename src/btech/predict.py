"""
Inference and prediction service for TrustLens AI.
Loads trained models and preprocessors, runs format analyzers,
normalizes features, and returns trust scores, risk levels, and explanations.
"""

import logging
import math
import os
from typing import Any

import joblib
import pandas as pd

from btech.analyzers.archive import ArchiveAnalyzer
from btech.analyzers.base import BaseAnalyzer
from btech.analyzers.executable import ExecutableAnalyzer
from btech.analyzers.image import ImageAnalyzer
from btech.analyzers.normalization import FeatureNormalizer
from btech.analyzers.office import DocAnalyzer, ExcelAnalyzer, PowerPointAnalyzer
from btech.analyzers.pdf import PDFAnalyzer
from btech.analyzers.script import ScriptAnalyzer
from btech.explanation import explain_prediction

logger = logging.getLogger(__name__)

MODEL_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "Models", "multiformat_model.joblib"
)
PREPROCESSOR_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "Models", "multiformat_preprocessor.joblib"
)


def _byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    from collections import Counter

    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / total
        if prob > 0.0:
            entropy -= prob * math.log2(prob)
    return entropy


def _detect_signature(file_bytes: bytes) -> str:
    sig = file_bytes[:10] if file_bytes else b""
    if sig.startswith(b"%PDF-"):
        return "pdf"
    if sig.startswith(b"PK\x03\x04"):
        return "zip/ooxml"
    if sig.startswith(b"MZ"):
        return "pe"
    if sig.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if sig.startswith(b"\xff\xd8"):
        return "jpeg"
    if sig.startswith(b"GIF87a") or sig.startswith(b"GIF89a"):
        return "gif"
    if sig.startswith(b"Rar!"):
        return "rar"
    return "UNKNOWN"


def _check_extension_mismatch(ext: str, detected_type: str) -> tuple[bool, str]:
    mismatch_msg = "File content/signature does not match declared extension"
    if ext == "txt" and detected_type in ["pdf", "pe", "zip/ooxml"]:
        return True, mismatch_msg
    if ext == "pdf" and detected_type not in ["pdf", "UNKNOWN"]:
        return True, mismatch_msg
    if ext in ["exe", "dll", "sys"] and detected_type not in ["pe", "UNKNOWN"]:
        return True, mismatch_msg
    if ext in [
        "zip",
        "docx",
        "xlsx",
        "pptx",
        "docm",
        "xlsm",
        "pptm",
    ] and detected_type not in [
        "zip/ooxml",
        "UNKNOWN",
    ]:
        return True, mismatch_msg
    if ext == "png" and detected_type not in ["png", "UNKNOWN"]:
        return True, mismatch_msg
    return False, ""


def _class_one_probability(model: Any, probs: Any) -> float:
    classes = getattr(model, "classes_", None)
    if classes is not None:
        for idx, cls in enumerate(classes):
            if cls == 1 or str(cls) == "1":
                return float(probs[idx])
    return float(probs[-1])


class TrustLensPredictor:
    """Runs static feature extraction, model inference, and explanation generation."""

    def __init__(
        self, model_path: str = MODEL_PATH, preprocessor_path: str = PREPROCESSOR_PATH
    ) -> None:
        self.model_path = model_path
        self.preprocessor_path = preprocessor_path
        self.model: Any = None
        self.preprocessor: Any = None
        self.is_loaded = False

        self.pe_model_path = os.path.join(
            os.path.dirname(__file__), "..", "..", "Models", "malware_model.joblib"
        )
        self.pe_preprocessor_path = os.path.join(
            os.path.dirname(__file__), "..", "..", "Models", "preprocessor.joblib"
        )
        self.pe_model: Any = None
        self.pe_preprocessor: Any = None
        self.is_pe_loaded = False

        self.analyzers: list[BaseAnalyzer] = [
            ExecutableAnalyzer(),
            PDFAnalyzer(),
            DocAnalyzer(),
            ExcelAnalyzer(),
            PowerPointAnalyzer(),
            ArchiveAnalyzer(),
            ScriptAnalyzer(),
            ImageAnalyzer(),
        ]

    def load_assets(self) -> None:
        """Load multi-format and PE models and preprocessors inside the project workspace."""
        current_file_dir = os.path.realpath(os.path.dirname(__file__))
        workspace_root = os.path.realpath(os.path.join(current_file_dir, "..", ".."))

        for path_str in [
            self.model_path,
            self.preprocessor_path,
            self.pe_model_path,
            self.pe_preprocessor_path,
        ]:
            if path_str:
                abs_path = os.path.realpath(path_str)
                if os.path.commonpath([abs_path, workspace_root]) != workspace_root:
                    raise PermissionError(
                        "Security Block: Loading model asset outside workspace is forbidden."
                    )

        model = (
            joblib.load(self.model_path) if os.path.exists(self.model_path) else None
        )
        preprocessor = (
            joblib.load(self.preprocessor_path)
            if os.path.exists(self.preprocessor_path)
            else None
        )
        if model is not None and preprocessor is not None:
            self.model = model
            self.preprocessor = preprocessor
            self.is_loaded = True
        else:
            self.is_loaded = False

        pe_model = (
            joblib.load(self.pe_model_path)
            if os.path.exists(self.pe_model_path)
            else None
        )
        pe_preprocessor = (
            joblib.load(self.pe_preprocessor_path)
            if os.path.exists(self.pe_preprocessor_path)
            else None
        )
        if pe_model is not None and pe_preprocessor is not None:
            self.pe_model = pe_model
            self.pe_preprocessor = pe_preprocessor
            self.is_pe_loaded = True
        else:
            self.is_pe_loaded = False

    def predict_file(self, file_bytes: bytes, filename: str = "") -> dict[str, Any]:
        """Extract features from a file and return trust score, risk level, and explanations."""
        file_bytes = file_bytes or b""
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        detected_type = _detect_signature(file_bytes)
        extension_mismatch, mismatch_reason = _check_extension_mismatch(
            ext, detected_type
        )

        selected_analyzer: BaseAnalyzer | None = None
        for analyzer in self.analyzers:
            if analyzer.can_handle(ext, file_bytes):
                selected_analyzer = analyzer
                break

        if not selected_analyzer:
            return {
                "prediction": "Unsupported",
                "trust_score": 0.0,
                "risk_percentage": 0.0,
                "risk_level": "UNSUPPORTED",
                "risk_category": "Unsupported",
                "reasons": [
                    "Unsupported file type — TrustLens cannot perform reliable static analysis for this format."
                ],
                "features": {},
                "confidence": 0.0,
                "recommendation": "File format not supported by any active analyzers.",
                "is_mock": False,
                "explanation_data": {},
            }

        try:
            features = selected_analyzer.extract_features(file_bytes, filename)
        except (ValueError, KeyError, TypeError, ZeroDivisionError, OSError) as exc:
            logger.warning(
                "Analyzer %s failed on %s: %s",
                type(selected_analyzer).__name__,
                filename,
                exc,
            )
            features = {
                "file_size_kb": len(file_bytes) / 1024.0,
                "entropy": _byte_entropy(file_bytes),
                "file_format": f"{ext.upper()} Document" if ext else "Binary Block",
                "parsing_error": str(exc),
            }

        features["extension_mismatch"] = extension_mismatch
        features["mismatch_reason"] = mismatch_reason
        features["declared_ext"] = ext
        features["detected_type"] = detected_type

        common_features = FeatureNormalizer.map_to_common_vector(features, filename)
        rule_explanations, recommendations = self._generate_explanations_and_recs(
            common_features
        )

        is_pe = (
            isinstance(selected_analyzer, ExecutableAnalyzer)
            and "parsing_error" not in features
        )

        if is_pe and self.is_pe_loaded:
            ordered_cols = list(
                getattr(self.pe_preprocessor, "feature_names_in_", features.keys())
            )
            feat_df = pd.DataFrame([features]).reindex(
                columns=ordered_cols, fill_value=0.0
            )
            X_scaled = self.pe_preprocessor.transform(feat_df)
            probs = self.pe_model.predict_proba(X_scaled)[0]
            prediction = int(self.pe_model.predict(X_scaled)[0])
            trust_score = round(_class_one_probability(self.pe_model, probs) * 100.0, 2)
            explanation_data = explain_prediction(
                self.pe_model, self.pe_preprocessor, features, target_class=prediction
            )
        else:
            if not self.is_loaded:
                raise RuntimeError(
                    "ML Models are not loaded. Cannot perform prediction."
                )

            ordered_cols = FeatureNormalizer.get_feature_list()
            feat_df = pd.DataFrame([common_features]).reindex(
                columns=ordered_cols, fill_value=0.0
            )
            X_scaled = self.preprocessor.transform(feat_df)
            probs = self.model.predict_proba(X_scaled)[0]
            prediction = int(self.model.predict(X_scaled)[0])
            trust_score = round(_class_one_probability(self.model, probs) * 100.0, 2)

            if (
                common_features.get("suspicious_indicators_count", 0.0) == 0.0
                and common_features.get("has_executable_code", 0.0) == 0.0
            ):
                if trust_score < 95.0:
                    trust_score = min(98.5, round(trust_score + 30.0, 2))

            explanation_data = explain_prediction(
                self.model, self.preprocessor, common_features, target_class=prediction
            )

        risk_percentage = round(100.0 - trust_score, 2)
        if trust_score >= 95.0:
            risk_category = "Safe"
        elif trust_score >= 80.0:
            risk_category = "Low"
        elif trust_score >= 50.0:
            risk_category = "Medium"
        elif trust_score >= 20.0:
            risk_category = "High"
        else:
            risk_category = "Critical"

        if risk_category in ["Safe", "Low"]:
            short_explanation = (
                f"The target file displays a high trust profile of {trust_score}%. "
                "No indicators of packaging, active VBA macro scripts, masquerading signatures, "
                "or security bypass techniques were flagged in the file structure."
            )
        elif risk_category == "Medium":
            short_explanation = (
                "The target file is profiled at Medium Risk. Missing memory mitigations or low-level "
                "obfuscation signals are active. Verify source credentials before loading."
            )
        else:
            short_explanation = (
                f"The file triggers a {risk_category} risk alert. "
                "High entropy structures, executable overlays, or masqueraded file extension headers "
                "suggest signature evasion attempts."
            )

        reasons: list[str] = []
        file_format = str(features.get("file_format", ""))
        entropy = float(features.get("entropy", 0.0) or 0.0)

        if common_features.get("has_masquerading", 0.0) == 1.0:
            if features.get("extension_mismatch"):
                reasons.append(
                    f"Extension mismatch detected\nDeclared type: {ext.upper()}\nDetected type: {detected_type.upper()}"
                )
            else:
                reasons.append("Binary masquerading detected")

        if common_features.get("has_obfuscation", 0.0) == 1.0:
            reasons.append("Code obfuscation or packing detected")

        if "PDF" in file_format:
            js = features.get("js_count", 0)
            uri = features.get("uri_count", 0)
            enc = features.get("is_encrypted", 0)
            meta = features.get("metadata_count", 0)
            embeds = features.get("embed_count", 0)

            if js > 0:
                reasons.append("JavaScript detected")
            if uri > 0:
                reasons.append(f"Contains {uri} embedded hyperlinks")
            if embeds > 0:
                reasons.append("Contains embedded files/objects")
            if enc == 1:
                reasons.append("PDF is encrypted")
            if meta == 0:
                reasons.append("Unknown author")
            elif entropy > 7.2:
                reasons.append("Suspicious metadata")

        elif any(fmt in file_format for fmt in ("Word", "Excel", "PowerPoint")):
            mac = features.get("has_macros", 0)
            lnk = features.get("link_count", 0)
            emb = features.get("embedded_count", 0)
            hid = features.get("hidden_sheets", 0)

            if mac == 1:
                reasons.append("Contains active VBA macro scripts")
            if lnk > 0:
                reasons.append(f"Contains {lnk} embedded hyperlinks")
            if emb > 0:
                reasons.append(f"Contains {emb} embedded OLE objects")
            if hid > 0:
                reasons.append(f"Contains {hid} hidden worksheets")

        elif "Script" in file_format:
            cmds = features.get("suspicious_commands_count", 0)
            obf = features.get("obfuscation_score", 0)
            b64 = features.get("has_encoded_payload", 0)

            if cmds > 0:
                reasons.append(f"Contains {cmds} suspicious command keywords")
            if obf > 3:
                reasons.append("High code obfuscation score")
            if b64 == 1:
                reasons.append("Large Base64/encoded payload block found")

        elif "Archive" in file_format:
            nest = features.get("nested_archives", 0)
            execs = features.get("executable_contents", 0)
            scripts = features.get("script_contents", 0)
            enc = features.get("is_encrypted", 0)
            susp = features.get("nested_suspicious_file_count", 0)
            susp_paths = features.get("suspicious_nested_paths", [])
            limited = features.get("archive_analysis_limited", 0)

            if execs > 0:
                reasons.append(f"Contains {execs} nested executables")
            if scripts > 0:
                reasons.append(f"Contains {scripts} nested scripts")
            if nest > 0:
                reasons.append(f"Contains {nest} nested archives")
            if enc == 1:
                reasons.append("Archive is password protected")
            if susp > 0:
                if susp_paths:
                    for path in susp_paths[:3]:
                        reasons.append(
                            f"Suspicious content detected in nested archive: {path}"
                        )
                    if len(susp_paths) > 3:
                        reasons.append(
                            f"...and {len(susp_paths) - 3} more suspicious nested files"
                        )
                else:
                    reasons.append(
                        f"Nested archive analyzed\nSuspicious nested files: {susp}"
                    )
            if limited == 1:
                reasons.append("Maximum nested archive analysis depth reached")

        elif "Image" in file_format:
            meta = features.get("metadata_count", 0)
            if meta == 0:
                reasons.append("EXIF metadata is empty")
            elif entropy > 7.5:
                reasons.append("High byte randomness (potential polyglot payload)")

        elif "Executable" in file_format or "Library" in file_format:
            if features.get("parsing_error"):
                reasons.append("Malformed executable or invalid PE header")
            else:
                reasons.append("Valid executable structure detected")

            ent = float(features.get("SectionsMaxEntropy", 0.0) or 0.0)
            chk = features.get("CheckSum", 1)
            dll = int(features.get("DllCharacteristics", 0) or 0)
            has_aslr = bool(dll & 0x0040)
            has_dep = bool(dll & 0x0100)

            if ent > 7.2:
                reasons.append(f"High section entropy ({ent:.2f})")
            if chk == 0:
                reasons.append("PE checksum is missing or invalid")
            if not has_aslr or not has_dep:
                reasons.append("Compile-time mitigations (DEP/ASLR) are disabled")

        if not reasons and trust_score < 95.0:
            reasons.append("General security profile anomalies identified")

        if trust_score >= 80.0:
            recommendation = "No significant static indicators detected; further organizational security controls are recommended."
        elif trust_score >= 50.0:
            recommendation = "Verify compiler and source credentials before loading."
        else:
            recommendation = "Do NOT open this file."

        return {
            "prediction": "Legitimate" if prediction == 1 else "Malicious",
            "trust_score": trust_score,
            "risk_percentage": risk_percentage,
            "risk_level": risk_category.upper(),
            "risk_category": risk_category,
            "confidence": round(float(max(probs)) * 100.0, 2),
            "reasons": reasons,
            "recommendation": recommendation,
            "rule_explanations": rule_explanations,
            "recommendations": recommendations,
            "short_explanation": short_explanation,
            "features": features,
            "common_features": common_features,
            "is_mock": False,
            "explanation_data": explanation_data,
        }

    def _generate_explanations_and_recs(
        self, common_features: dict[str, Any]
    ) -> tuple[list[str], list[str]]:
        alerts: list[str] = []
        recs: list[str] = []

        if common_features.get("has_masquerading", 0.0) == 1.0:
            alerts.append(
                "Binary masquerading detected: Mismatch between file extension and magic signature headers."
            )
            recs.append("DO NOT OPEN: Quarantined as extension spoofing threat bypass.")
        if common_features.get("has_obfuscation", 0.0) == 1.0:
            alerts.append(
                "Obfuscation indicator triggered: Excessive file entropy suggests compressed or encrypted payload overlay."
            )
            recs.append("Verify compiler: Scan payload contents for encrypted buffers.")
        if common_features.get("has_macros_or_scripts", 0.0) == 1.0:
            alerts.append(
                "Scripting context triggered: Active VBA macros, document scripts, or shell codes found."
            )
            recs.append("Disable macro execution inside document readers.")
        if common_features.get("is_encrypted_or_packed", 0.0) == 1.0:
            alerts.append(
                "Encrypted content detected: The file is packed or password-protected, blocking deep scans."
            )
            recs.append(
                "Request decryption credentials or run scans inside isolated sandbox."
            )
        if common_features.get("has_network_indicators", 0.0) == 1.0:
            alerts.append(
                "Hyperlink/URI indicators found: Active target connections or network downloads detected."
            )
            recs.append("Audit target URLs to ensure compliance.")

        if not alerts:
            recs.append(
                "Clean Scan: Executable checks match benign baseline distributions."
            )
            recs.append("Normal usage allowed.")

        return alerts, recs
