import os
import tempfile
import unittest
from datetime import timedelta, timezone

import forensics


class DateParsingTests(unittest.TestCase):
    def test_parse_pdf_date_with_timezone_offset(self):
        dt = forensics.parse_pdf_date("D:20240517163045+02'30'")

        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2024)
        self.assertEqual(dt.month, 5)
        self.assertEqual(dt.day, 17)
        self.assertEqual(dt.hour, 16)
        self.assertEqual(dt.minute, 30)
        self.assertEqual(dt.second, 45)
        self.assertEqual(dt.tzinfo, timezone(timedelta(hours=2, minutes=30)))

    def test_parse_pdf_date_accepts_partial_dates(self):
        dt = forensics.parse_pdf_date("D:202405")

        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2024)
        self.assertEqual(dt.month, 5)
        self.assertEqual(dt.day, 1)
        self.assertEqual(dt.hour, 0)

    def test_parse_iso_date_returns_timezone_aware_datetime(self):
        dt = forensics.parse_iso_date("2024-05-17T16:30:45")

        self.assertIsNotNone(dt)
        self.assertEqual(dt.tzinfo, timezone.utc)


class RobustnessTests(unittest.TestCase):
    def setUp(self):
        forensics.load_translations("en")

    def test_detect_anomalies_ignores_non_numeric_docx_counters(self):
        analyses = [
            {
                "fichier": "Document 2024-05-17.docx",
                "type": "DOCX",
                "date_modification": "2024-05-17T16:30:45Z",
                "date_creation": "2024-05-17T10:00:00Z",
                "temps_edition_min": "not available",
                "revision": "n/a",
            }
        ]

        self.assertEqual(forensics.detect_anomalies(analyses), [])

    def test_pdf_report_escapes_metadata_markup(self):
        analyses = [
            {
                "fichier": "R&D <draft>.pdf",
                "chemin": "/tmp/R&D <draft>.pdf",
                "type": "PDF",
                "taille_fichier": 12,
                "version_pdf": "1.7",
                "nb_pages": 1,
                "createur_logiciel": "Scanner & OCR <Pro>",
                "producteur": "Quartz & Friends",
                "date_creation": "17/05/2024 à 16:30:45",
                "date_modification": "17/05/2024 à 16:31:00",
                "nb_images": 1,
                "chiffre": False,
                "objets_totaux": 5,
            }
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            output = os.path.join(tmpdir, "report.pdf")
            forensics.generate_pdf_report(analyses, [], output)

            self.assertTrue(os.path.exists(output))
            self.assertGreater(os.path.getsize(output), 0)


if __name__ == "__main__":
    unittest.main()
