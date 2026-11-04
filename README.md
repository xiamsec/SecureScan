first time setup (venv and node_modules are not in git):

cd backend && python3 -m venv venv && venv/bin/pip install -r requirements.txt && cd ..
cd frontend && npm install && cd ..


update::: go to the project file and run

cd project

python3 start.py


start.py will run backend and frontend both



------------------------------------------------------------------------



1,st cd backend
2,nd source venv/bin/activate

# Backend run command

uvicorn app:app --host 0.0.0.0 --port 8000 --reload  #[text](http://127.0.0.1:8000/)

# Frontend dev run command

> npm run dev   #[text](http://localhost:5173/)


main scanner url= [text](http://127.0.0.1:8000/scan)
