import os
import sys
import shutil
import subprocess
from pathlib import Path

def main():
    print("Building ProxyRecon as a single Windows Executable...")
    print("=" * 60)

    project_dir = Path(__file__).parent.resolve()
    backend_dir = project_dir / "backend"

    # Clean previous builds
    for dir_name in ['build', 'dist']:
        dir_path = project_dir / dir_name
        if dir_path.exists():
            print(f"Cleaning {dir_name} directory...")
            shutil.rmtree(dir_path)

    # Use the same Python that's running this script (portable across Windows/macOS/Linux)
    python_exe = sys.executable
    data_sep = ";" if os.name == "nt" else ":"

    print(f"Using Python: {python_exe}")
    print("Using PyInstaller via: python -m PyInstaller")

    # PyInstaller command (module style: python -m)
    cmd = [
        python_exe,
        "-m",
        "PyInstaller",
        "--name=ProxyRecon",
        "--noconfirm",
        "--onefile",
        "--clean",
        # Include templates
        f"--add-data={backend_dir / 'templates'}{data_sep}backend/templates",
        # Include static files if any
        f"--add-data={backend_dir / 'static'}{data_sep}backend/static",
        # Include mitm_script.py alongside (Mitmproxy needs it as subprocess)
        f"--add-data={backend_dir / 'mitm_script.py'}{data_sep}backend",
        # Hidden imports often needed by fastapi / mitmproxy
        "--hidden-import=uvicorn.logging",
        "--hidden-import=uvicorn.loops",
        "--hidden-import=uvicorn.loops.auto",
        "--hidden-import=uvicorn.protocols",
        "--hidden-import=uvicorn.protocols.http",
        "--hidden-import=uvicorn.protocols.http.auto",
        "--hidden-import=uvicorn.protocols.websockets",
        "--hidden-import=uvicorn.protocols.websockets.auto",
        "--hidden-import=uvicorn.lifespan",
        "--hidden-import=uvicorn.lifespan.on",
        "--hidden-import=jinja2",
        "--hidden-import=websockets",
        "--hidden-import=passlib",
        "--hidden-import=bcrypt",
    ]

    # Optional icon support if present
    icon_path = project_dir / "backend" / "static" / "proxyrecon.ico"
    if icon_path.exists():
        cmd.append(f"--icon={icon_path}")
    elif os.name == "nt":
        print("[INFO] Icon not found at backend/static/proxyrecon.ico, building without custom icon.")

    # On Windows, hide console for cleaner desktop app behavior (can remove if CLI logs are needed)
    if os.name == "nt":
        cmd.append("--noconsole")

    # Ensure dist path is project dist
    cmd.append(f"--distpath={project_dir / 'dist'}")
    cmd.append(f"--workpath={project_dir / 'build'}")

    # Add version metadata if a file exists
    version_file = project_dir / "version.txt"
    if version_file.exists() and os.name == "nt":
        cmd.append(f"--version-file={version_file}")

    # Avoid debug bootloader in release build
    cmd.append("--log-level=WARN")

    # Ensure backend cwd context for relative imports/assets
    os.chdir(str(project_dir))

    # Remove any stale spec file from old builds
    spec_file = project_dir / "ProxyRecon.spec"
    if spec_file.exists():
        try:
            spec_file.unlink()
        except Exception:
            pass

    # Final entrypoint
    cmd.append(str(backend_dir / "main.py"))

    # Remove duplicate entrypoint if accidentally appended by future edits
    if len(cmd) >= 2 and cmd[-1] == cmd[-2] == str(backend_dir / "main.py"):
        cmd.pop()
    print("Running PyInstaller...")
    print(f"Command: {' '.join(cmd)}")
    try:
        subprocess.run(cmd, check=True)
        print("\nBuild Successful!")
        exe_path = project_dir / "dist" / "ProxyRecon.exe"
        print(f"Executable is located at: {exe_path.resolve()}")
    except subprocess.CalledProcessError as e:
        print(f"\nBuild Failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
