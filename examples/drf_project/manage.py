#!/usr/bin/env python
"""Example customers API with redacto (see README.md). `python manage.py check` shows the
REDACTO system checks; `python manage.py runserver` serves it (SQLite in memory)."""

import os
import sys

if __name__ == "__main__":
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "drf_project.settings")
    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)
