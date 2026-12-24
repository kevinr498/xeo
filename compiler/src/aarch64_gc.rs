//! Closed ARM64 managed graph admission. The 0.74 frontend erases managed
//! names into compiler-only operations and literal root table indices. Repeat
//! exact signatures and lexical root flow at the target boundary.
use crate::{diag::{Diagnostic,Result},ir::{self,Expr,ExprKind as E,Stmt as S},types::{Integer,Primitive,Type}};
use std::collections::BTreeSet;
pub const STATE_BYTES:u64=520;
pub const METADATA_MAGIC:[u8;16]=[255,0,88,69,79,45,65,54,52,45,71,67,254,0,0,1];
const U:Type=Type::Primitive(Primitive::Integer(Integer{signed:false,bits:64}));
#[derive(Clone,Copy,PartialEq,Eq)]
enum Op{Create,Alias,Left,Right,SetLeft,SetRight,ClearLeft,ClearRight,Value,HasLeft,HasRight,Clear,Collect}
impl Op {
    fn get(n:&str)->Option<Self>{Some(match n{
        "$gc_create"=>Self::Create,"$gc_alias"=>Self::Alias,"$gc_left"=>Self::Left,"$gc_right"=>Self::Right,
        "$gc_setLeft"=>Self::SetLeft,"$gc_setRight"=>Self::SetRight,"$gc_clearLeft"=>Self::ClearLeft,"$gc_clearRight"=>Self::ClearRight,
        "$gc_value"=>Self::Value,"$gc_hasLeft"=>Self::HasLeft,"$gc_hasRight"=>Self::HasRight,"$gc_clear"=>Self::Clear,"$gc_collect"=>Self::Collect,_=>return None})}
    fn arity(self)->usize{match self{Self::Collect=>0,Self::Create|Self::Alias|Self::Left|Self::Right|Self::SetLeft|Self::SetRight=>2,_=>1}}
    fn result(self)->Type{match self{Self::Value=>U,Self::HasLeft|Self::HasRight=>Type::BOOL,_=>Type::Unit}}
    fn query(self)->bool{matches!(self,Self::Value|Self::HasLeft|Self::HasRight)}
    fn init(self)->bool{matches!(self,Self::Create|Self::Alias|Self::Left|Self::Right)}
}
fn bad(msg:&str)->Diagnostic{Diagnostic::new("TARGET-002",format!("linux-aarch64 managed graph: {msg}"),0..0)}
fn req(ok:bool,msg:&str)->Result<()>{if ok{Ok(())}else{Err(bad(msg))}}
fn root(e:&Expr)->Result<u64>{
    if let E::Int(i)=e.kind {if e.ty==U && i<64{return Ok(1u64<<i);}}
    Err(bad("root must be canonical literal UInt64 0..63"))
}
fn active(e:&Expr,live:u64)->Result<()>{req(live&root(e)?!=0,"use of inactive lexical root")}
fn scalar(t:&Type)->bool{matches!(t,Type::Primitive(_))}
pub fn validate(p:&ir::Program)->Result<()> {
    let Some(pages)=p.gc_pages else{return Err(bad("missing exact GC budget"));};
    req((1..=16).contains(&pages)&&p.heap_pages.is_none()&&p.listener.is_none()&&p.proofs.is_empty()&&p.error_types.is_empty(),"GC profile must be isolated")?;
    req(p.main==0&&p.functions.len()>=2&&p.functions.len()<=14,"one main and used intrinsic stubs required")?;
    let main=&p.functions[0];
    req(main.name=="main"&&main.args.is_empty()&&main.result==Type::Unit,"GC main identity")?;
    let mut names=BTreeSet::new();let mut ops=vec![None];
    for f in &p.functions{
        req(f.throws.is_empty()&&f.requires.is_none()&&f.arena_slots.is_empty()&&f.heap_slots.is_empty(),"no resource or effect in graph profile")?;
    }
    for f in &p.functions[1..] {
        let op=Op::get(&f.name).ok_or_else(||bad("unknown graph intrinsic"))?;
        req(crate::gc::intrinsic(&f.name).is_some()&&names.insert(&f.name),"duplicate graph intrinsic")?;
        req(f.args==vec![U;op.arity()]&&f.result==op.result()&&f.locals==op.arity()&&f.scratch==0,"exact graph intrinsic signature")?;
        req(match (&f.result,f.body.as_slice()){
            (Type::Unit,[])=>true,
            (t,[S::Return(Some(Expr{ty,kind:E::Int(0)}))])=>*t==U&&*ty==U,
            (t,[S::Return(Some(Expr{ty,kind:E::Bool(false)}))])=>*t==Type::BOOL&&*ty==Type::BOOL,
            _=>false
        },"exact sealed dummy intrinsic body")?;
        ops.push(Some(op));
    }
    let mut check=Check{ops:&ops,used:BTreeSet::new(),declared:0};
    let out=check.block(&main.body,0)?;
    req(out.is_none()||out==Some(0),"main retains roots after fallthrough")?;
    req(check.used.len()+1==p.functions.len(),"unused or absent sealed graph intrinsic")?;
    Ok(())
}
struct Check<'a>{ops:&'a[Option<Op>],used:BTreeSet<usize>,declared:u64}
impl Check<'_> {
    fn call(&mut self,id:usize,args:&[Expr],ty:&Type)->Result<Op>{
        let op=self.ops.get(id).copied().flatten().ok_or_else(||bad("unknown or recursive graph call"))?;
        req(args.len()==op.arity()&&*ty==op.result(),"exact graph call shape")?;
        self.used.insert(id);Ok(op)
    }
    fn expr(&mut self,e:&Expr,live:u64)->Result<()> {
        req(scalar(&e.ty)||e.ty==Type::Unit,"graph expressions require primitive scalars")?;
        match &e.kind{
            E::Int(_)|E::Bool(_)|E::String(_)|E::Local(_)=>Ok(()),
            E::Call(id,args)=>{let op=self.call(*id,args,&e.ty)?;req(op.query(),"graph mutation only as complete statement")?;active(&args[0],live)},
            E::Print(v)|E::Unary(_,v)|E::Convert{value:v,..}=>self.expr(v,live),
            E::Binary(_,a,b)=>{self.expr(a,live)?;self.expr(b,live)},
            _=>Err(bad("unsupported graph expression")),
        }
    }
    fn block(&mut self,b:&[S],incoming:u64)->Result<Option<u64>>{
        let mut live=incoming;let mut i=0;
        while i<b.len(){
            match &b[i]{
                S::Store(_,e)=>{req(scalar(&e.ty),"graph scalar local only")?;self.expr(e,live)?;}
                S::Expr(e)=>{
                    if let E::Call(id,args)=&e.kind {
                        let op=self.call(*id,args,&e.ty)?;
                        if op.query(){active(&args[0],live)?;}
                        else if op.init(){
                            let dest=root(&args[0])?;
                            if op==Op::Create{self.expr(&args[1],live)?;req(args[1].ty==U,"exact UInt64 node payload")?;}
                            else{active(&args[1],live)?;}
                            if live&dest==0 {
                                req(self.declared&dest==0 && dest.trailing_zeros()==self.declared.count_ones(),"noncanonical or reused lexical root declaration")?;
                                self.declared|=dest;
                            }
                            live|=dest;
                        }else if op==Op::Clear{
                            // Source lowering emits only suffix cleanup.
                            // Ordinary block clears exactly its new roots in
                            // reverse lexical order. Bare return clears all
                            // currently live roots (frontend's name order).
                            let mut end=i;
                            while end<b.len(){
                                let S::Expr(Expr{kind:E::Call(id,_),..})=&b[end] else{break};
                                if self.ops.get(*id).copied().flatten()!=Some(Op::Clear){break;}end+=1;
                            }
                            let returning=end+1==b.len()&&matches!(b[end],S::Return(None));
                            req(returning||end==b.len(),"root clear must be a block-exit suffix")?;
                            let expected=if returning{live}else{live&!incoming};
                            let mut cleared=0;
                            for stmt in &b[i..end]{
                                let S::Expr(Expr{ty,kind:E::Call(id,args)})=stmt else{unreachable!()};
                                req(self.call(*id,args,ty)?==Op::Clear,"clear intrinsic mismatch")?;
                                let bit=root(&args[0])?;
                                req(expected&bit!=0&&cleared&bit==0,"root cleanup must clear exact live scope")?;
                                if !returning {req(bit==1u64<<(63-(expected&!cleared).leading_zeros()),"root cleanup order")?;}
                                cleared|=bit;
                            }
                            req(cleared==expected,"missing lexical root cleanup")?;
                            live&=!cleared;
                            if returning {req(live==0,"return retains roots")?;return Ok(None);}
                            break;
                        }else if op!=Op::Collect{
                            active(&args[0],live)?;
                            if matches!(op,Op::SetLeft|Op::SetRight){active(&args[1],live)?;}
                        }
                    }else{self.expr(e,live)?;}
                }
                S::If(c,yes,no)=>{
                    self.expr(c,live)?;
                    let a=self.block(yes,live)?;let z=self.block(no,live)?;
                    if a.is_none()&&z.is_none(){req(i+1==b.len(),"unreachable statements after terminal branches")?;return Ok(None);}
                }
                S::While(c,b)=>{self.expr(c,live)?;let out=self.block(b,live)?;req(out.is_none()||out==Some(live),"loop changes outer root mask")?;}
                S::Return(None)=>{req(live==0&&i+1==b.len(),"bare return retains roots or has later statements")?;return Ok(None);}
                _=>return Err(bad("unsupported graph statement")),
            }
            i+=1;
        }
        req(live==incoming,"continuing block retains new roots or cleared outer roots")?;
        Ok(Some(live))
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn program(src:&str)->ir::Program{
        let manifest=crate::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[memory.gc]\npages=1\n").unwrap();
        crate::check_with_manifest(src,Some(&manifest)).unwrap()
    }
    #[test]
    fn target_graph_rejects_forged_intrinsic_root_flow_and_profile(){
        let good=program("import std.gc fn main(){let a=gc.node(UInt64(1)) if true{let b=gc.node(UInt64(2)) gc.setRight(a,b)} gc.collect()}");
        assert!(crate::aarch64::generate(&good).is_ok());
        let clear=good.functions.iter().position(|f|f.name=="$gc_clear").unwrap();
        let create=good.functions.iter().position(|f|f.name=="$gc_create").unwrap();
        for n in 0..20{
            let mut p=good.clone();
            match n{
                0=>p.gc_pages=None,
                1=>p.gc_pages=Some(0),
                2=>p.gc_pages=Some(17),
                3=>p.heap_pages=Some(1),
                4=>p.functions[create].name="$gc_fake".into(),
                5=>p.functions[create].args[0]=Type::BOOL,
                6=>p.functions[create].body.push(S::Return(None)),
                7=>p.functions[create].locals+=1,
                8=>p.functions[create].result=U,
                9=>p.functions[clear].name="$gc_create".into(),
                10=>p.functions[0].body.pop().map(|_|()).unwrap(),
                11=>{let S::If(_,a,_)=&mut p.functions[0].body[1]else{panic!()};a.pop();},
                12=>{let S::Expr(Expr{kind:E::Call(_,args),..})=&mut p.functions[0].body[0]else{panic!()};args[0].kind=E::Int(64);},
                13=>{let S::Expr(Expr{kind:E::Call(_,args),..})=&mut p.functions[0].body[0]else{panic!()};args[0].kind=E::Local(0);},
                14=>{let S::Expr(Expr{kind:E::Call(_,args),..})=&mut p.functions[0].body[0]else{panic!()};args[1].ty=Type::BOOL;},
                15=>{let S::If(_,a,_)=&mut p.functions[0].body[1]else{panic!()};let S::Expr(Expr{kind:E::Call(_,args),..})=&mut a[1]else{panic!()};args[1].kind=E::Int(63);},
                16=>{let S::If(_,a,_)=&mut p.functions[0].body[1]else{panic!()};let S::Expr(Expr{kind:E::Call(_,args),..})=a.last_mut().unwrap()else{panic!()};args[0].kind=E::Int(0);},
                17=>{let S::Expr(Expr{kind:E::Call(_,args),..})=&mut p.functions[0].body[0]else{panic!()};args[0].kind=E::Int(1);},
                18=>{let S::Expr(Expr{kind:E::Call(id,_),..})=&mut p.functions[0].body[0]else{panic!()};*id=0;},
                19=>p.functions[0].body.insert(0,S::Return(None)),
                _=>unreachable!()
            }
            assert!(crate::aarch64::generate(&p).is_err(),"managed mutation {n}");
        }
        let good=program("import std.gc fn main(){let a=gc.node(UInt64(1)) if true{return;}else{return;}}");
        assert!(crate::aarch64::generate(&good).is_ok());
        let mut p=good.clone();let S::If(_,a,_)=&mut p.functions[0].body[1]else{panic!()};a.remove(0);
        assert!(crate::aarch64::generate(&p).is_err());
    }
}
