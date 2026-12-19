name: Reorganize Repository Structure

on:
  workflow_dispatch:

permissions:
  contents: write

jobs:
  reorganize:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Move and rename files
        run: |
          mkdir -p docs reference/python

          if [ -f "Header Field Definitions" ]; then
            git mv "Header Field Definitions" "docs/01-header-definitions.md"
          fi

          if [ -f 'Cryptographic Notary, \Delta t Timelock, and Duress Steganography.md' ]; then
            git mv 'Cryptographic Notary, \Delta t Timelock, and Duress Steganography.md' "docs/02-notary-timelock-duress.md"
          fi

          if [ -f "Four-Zone Dynamic Memory Triage & Semantic Compression" ]; then
            git mv "Four-Zone Dynamic Memory Triage & Semantic Compression" "docs/03-memory-triage.md"
          fi

          if [ -f "Python code" ]; then
            git mv "Python code" "reference/python/uni_core_sdk.py"
          fi

          if [ -f "Python rus" ]; then
            git mv "Python rus" "reference/python/uni_core_sdk_ru.py"
          fi

      - name: Commit and push changes
        run: |
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          if git diff --cached --quiet; then
            echo "Nothing to move, already organized."
          else
            git commit -m "chore: reorganize repository structure into docs/ and reference/python/"
            git push
          fi
