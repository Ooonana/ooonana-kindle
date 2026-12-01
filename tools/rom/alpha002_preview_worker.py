# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Only the sealed preview namespace may enter; no reference input arguments."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import alpha002_runtime as runtime
import alpha002_boundary as b
import alpha002_inputs as safe

def main():
    b.need(len(sys.argv)==1,"preview accepts no arguments")
    state=runtime.isolated()
    b.need(state["record"]["stage"]=="preview","preview scope")
    environment=b.strict_json(safe.read(Path("/inputs/environment.json"),1<<20))
    closure=b.strict_json(safe.read(Path("/inputs/closure.json"),1<<20))
    import alpha002_driver as driver
    result=driver.drive("preview",state["record"]["checkout"],environment,closure,Path("/scratch"))
    b.need(result["production_authorized"] is False and result["retained_artifacts"]==0,
           "preview never authorizes installation")

if __name__=="__main__":
    main()
