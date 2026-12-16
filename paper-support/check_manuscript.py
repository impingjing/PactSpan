"""Compile and check the submission PDF, including the end of the main text and every float."""
import argparse
from contextlib import nullcontext
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import fitz

ROOT = Path(__file__).resolve().parents[1]
LATEX = ROOT/'latex'
STEM = 'usenixsecurity2027'
BODY_LIMIT = 13
SOURCE_DATE = '1795305600'  # UTC midnight of the frozen study date, 2026-11-22.


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def check_build(source, build, inventory):
    log=(build/(STEM+'.log')).read_text(errors='replace')
    issues=re.findall(r'^.*(?:Overfull \\[hv]box|undefined (?:references|citations)|(?:Citation|Reference) [^\n]*undefined|^!|Fatal error).*$',
                      log,flags=re.IGNORECASE|re.MULTILINE)
    require(not issues, '\n'.join(issues))
    bib=(build/(STEM+'.blg')).read_text(errors='replace')
    require('Database file #1: reference.bib' in bib and 'Warning--' not in bib, 'BibTeX failed to resolve the bibliography')
    used={Path('reference.bib')}
    for line in (build/(STEM+'.fls')).read_text().splitlines():
        if line.startswith('INPUT '):
            path=(source/line[6:]).resolve()
            if path.is_relative_to(source):
                used.add(path.relative_to(source))
    require(used==set(inventory), 'unused or unexpected LaTeX inputs: '+str(used^set(inventory)))


def check_layout(source, build, figure_files):
    tex=(source/(STEM+'.tex')).read_text()
    require(not re.search(r'\bR[4678]\b',tex),'historical revision label in the manuscript')
    aux=(build/(STEM+'.aux')).read_text()
    labels={s:(number,int(page)) for s,number,page in re.findall(r'\\newlabel\{([^}]+)\}\{\{([^}]*)\}\{(\d+)\}',aux)}
    main_end=labels['end:main-text'][1]
    data_figures={}
    for block in re.finditer(r'\\begin\{figure(\*?)\}(.*?)\\end\{figure\1\}',tex,flags=re.DOTALL):
        images=re.findall(r'\\includegraphics\[([^]]*)\]\{([^}]+)\}',block[2])
        if not images:
            continue
        label=re.search(r'\\label\{([^}]+)\}',block[2])[1]
        for size,filename in images:
            require(not block[1] and size==r'width=\columnwidth','data figure uses a double column or a different width: '+filename)
            require(Path(filename) not in data_figures,'duplicate data figure '+filename)
            data_figures[Path(filename)]=labels[label]
    require(set(data_figures)==figure_files,'compiled data plots differ from the figure inventory')
    sections={}
    captions={}
    with fitz.open(build/(STEM+'.pdf')) as pdf:
        for i,p in enumerate(pdf,1):
            for x0,_,x1,_,body,*_ in p.get_text('blocks'):
                lines=body.splitlines()
                for name in ('Conclusion','Ethical Considerations','Open Science','References'):
                    if name in lines:
                        sections[name]=i
                for match in re.finditer(r'^(Figure|Table) (\d+):',body,flags=re.MULTILINE):
                    key=(match[1],match[2])
                    require(key not in captions,'duplicate rendered caption '+str(key))
                    captions[key]=(i,(x1-x0)/p.rect.width)
        pages=len(pdf)
    require(sections['Conclusion']<=main_end<=BODY_LIMIT,'main text ends on page '+str(main_end))
    require(main_end<=sections['Ethical Considerations']<=sections['Open Science']<=sections['References'],
            'back matter order differs')
    for label,(number,page) in labels.items():
        if not label.startswith(('fig:','tab:')):
            continue
        kind='Figure' if label.startswith('fig:') else 'Table'
        require(captions[kind,number][0]==page<=BODY_LIMIT,'main float outside the page limit: '+label)
    require(captions['Figure','1'][0]==1 and 'figures/pactspan-motivation' in tex,'motivation figure missing from first page')
    for path,(number,page) in data_figures.items():
        actual,width=captions['Figure',number]
        require(actual==page and width<0.45,'rendered data caption crosses the column: '+str(path))
    return pages,main_end,len(captions),len(data_figures)


def compile_paper(work, output):
    source=(work/'src').resolve()
    build=(work/'build').resolve()
    source.mkdir()
    build.mkdir()
    inventory={}
    for p in LATEX.rglob('*'):
        if not p.is_file() or p==LATEX/(STEM+'.pdf'):
            continue
        require(p.suffix in {'.tex','.sty','.bib','.pdf'},'unexpected file in latex/: '+str(p))
        rel=p.relative_to(LATEX)
        target=source/rel
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(p,target)
        inventory[rel]=digest(target)
    env=os.environ.copy()
    env.setdefault('SOURCE_DATE_EPOCH',SOURCE_DATE)
    env.update(FORCE_SOURCE_DATE='1',TZ='UTC')
    cmd=['latexmk','-cd','-pdf','-recorder','-interaction=nonstopmode','-halt-on-error','-outdir='+str(build),str(source/(STEM+'.tex'))]
    with (work/'latexmk.log').open('w') as log:
        proc=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,env=env)
    if proc.returncode:
        print('\n'.join((work/'latexmk.log').read_text(errors='replace').splitlines()[-45:]),file=sys.stderr)
        proc.check_returncode()
    check_build(source,build,inventory)
    pages,main_end,floats,plots=check_layout(source,build,{n for n in inventory if n.suffix=='.pdf'})
    require(all(digest(LATEX/n)==v for n,v in inventory.items()), 'source changed during the build')
    pdf=build/(STEM+'.pdf')
    if output:
        with tempfile.NamedTemporaryFile(dir=output.parent,prefix='.pactspan-paper-',delete=False) as tmp:
            staging=Path(tmp.name)
        try:
            shutil.copyfile(pdf,staging)
            staging.chmod(0o644)
            staging.replace(output)
        finally:
            staging.unlink(missing_ok=True)
    print(f'{main_end} main pages, {pages} total, {floats} captions, {plots} single-column plots')
    print(f'{len(inventory)} compilation inputs, PDF SHA-256 {digest(pdf)}')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--work-dir',type=Path,help='existing empty directory in which to retain TeX sources and logs')
    p.add_argument('--publish',action='store_true',help='replace the manuscript PDF after all checks succeed')
    a=p.parse_args()
    subprocess.run([sys.executable,'-B',str(ROOT/'paper-support/paper_evidence.py'),'--section','all'],check=True)
    if a.work_dir:
        require(a.work_dir.is_dir() and not any(a.work_dir.iterdir()),'choose an empty build directory')
    ctx=nullcontext(a.work_dir) if a.work_dir else tempfile.TemporaryDirectory(prefix='pactspan-paper-')
    with ctx as w:
        compile_paper(Path(w),LATEX/(STEM+'.pdf') if a.publish else None)
