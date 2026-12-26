@echo off
setlocal
rem Run the DebloatStudio test suite (stdlib unittest, no external packages).
set "ROOT=%~dp0.."
pushd "%ROOT%"
set "PYTHONPATH=%ROOT%src"
py -3 -m unittest discover -s src\tests -p "test_*.py" -v
set "RC=%errorlevel%"
popd
exit /b %RC%