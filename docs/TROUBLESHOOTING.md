# Troubleshooting

| Symptom | Check |
| --- | --- |
| Startup rejects configuration | Generate a key. Check the optional XTRAPLOIT_KEYS JSON, unique tokens and role names. An empty object is invalid. |
| Sign-in fails | Re-enter the server's key, verify the port and check whether a multi-user configuration overrides the single key. A page refresh clears the browser session. |
| Missing project or 403 | Check the project ID, assigned memberships and exact scope. A new project is required to change scope. |
| Empty module results | Import a registered asset first. Omitted header or certificate evidence returns unknown. |
| Lab disabled | The project must explicitly allow app.test. Open its lab gate before generating samples. |
| Docker capture fails | Check Docker availability, Linux container support, registry trust and image access. Do not weaken TLS verification or isolation. |
| 413 | Reduce the JSON document or begin another project. Export important results before approaching project limits. |
| 429 | Wait a minute and reduce polling or retries. |
| Old records after an external CLI update | Revisit the project from the navigation menu. The UI polls only while known jobs are active on relevant views. |
| Missing Chromium | Run `uv run playwright install chromium` on a supported development host. Linux may also require Playwright system dependencies. |
| Newer schema error | Use a compatible build and a backup copy. Do not edit the schema version by hand. |
