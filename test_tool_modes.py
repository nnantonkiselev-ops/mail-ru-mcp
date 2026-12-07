import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

class TestMode(unittest.TestCase):
    def tool_names(self,mode):
        env={**os.environ,"MAILRU_MODE":mode}
        r=subprocess.run([sys.executable,"-c","import json,server; print(json.dumps(sorted(server.TOOL_FUNCTIONS)))"],
                         capture_output=True,text=True,check=True,timeout=12,env=env,cwd=Path(__file__).parent)
        return set(json.loads(r.stdout))
    def test_readonly_and_manage_lists(self):
        common={"mailru_search","mailru_read","mailru_list_folders","mailru_list_attachments",
                "mailru_fetch_attachment","mailru_attachment_chunk"}
        self.assertEqual(self.tool_names("read-only"),common)
        self.assertEqual(self.tool_names("manage"),common|{"mailru_move","mailru_copy","mailru_create_folder",
                "mailru_set_flags","mailru_prepare_send","mailru_send_approved"})
    def test_bridge_validation(self):
        import server
        self.assertEqual(server.call_tool("approve",{"plan_id":"0"*32}),{"error":"unsupported_operation"})
        for value in (True,"1",None):
            self.assertEqual(server.call_tool("mailru_read",{"uid":value,"uidvalidity":1}),{"error":"invalid_arguments"})

if __name__=="__main__":
    unittest.main()
