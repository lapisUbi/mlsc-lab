import sys
from .mutation import mutate
if __name__=='__main__':
    mutate(sys.argv[1],sys.argv[2],sys.argv[3] if len(sys.argv)>3 else None)
