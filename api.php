<?php
/* IFCU server API: shared storage so every device sees admin edits. Data lives in /data (blocked from the web). */
session_start();
const DB=__DIR__.'/data/db.json',AU=__DIR__.'/data/auth.json',FL=__DIR__.'/data/fail.json';
function base(){return '//'.$_SERVER['HTTP_HOST'].rtrim(dirname($_SERVER['SCRIPT_NAME']),'/').'/';}
function readdb(){return is_file(DB)?json_decode(file_get_contents(DB),true):null;}
function writedb($d){file_put_contents(DB,json_encode($d,JSON_UNESCAPED_UNICODE),LOCK_EX);}
function auth(){return is_file(AU)?json_decode(file_get_contents(AU),true):['user'=>'admin','hash'=>password_hash('IFCU@2026!',PASSWORD_DEFAULT),'defaultPw'=>true];}
function walk(&$v,$f){if(is_array($v))foreach($v as &$x)walk($x,$f);elseif(is_string($v))$v=$f($v);}
function out($d){$b=base();walk($d,function($s)use($b){if(strpos($s,'uploads/')===0)return $b.$s;return str_replace(['"uploads/',"'uploads/"],['"'.$b.'uploads/',"'".$b.'uploads/'],$s);});return $d;}
function inn($d){$b=base();walk($d,fn($s)=>str_replace($b.'uploads/','uploads/',$s));return $d;}
function pub($d){unset($d['auth'],$d['messages'],$d['analytics']);$d['comments']=array_values(array_map(function($c){unset($c['email']);return $c;},array_filter($d['comments']??[],fn($c)=>($c['status']??'')==='approved')));return $d;}
function isadmin(){return !empty($_SESSION['adm']);}
function js($x,$code=200){http_response_code($code);header('Content-Type: application/json');header('Cache-Control: no-store');echo json_encode($x);exit;}
function ip(){return $_SERVER['REMOTE_ADDR']??'0';}
function limit($k,$n,$sec){$f=sys_get_temp_dir().'/ifcu_'.md5($k.ip());$a=is_file($f)?json_decode(file_get_contents($f),true):[];$a=array_values(array_filter($a,fn($t)=>$t>time()-$sec));if(count($a)>=$n)return false;$a[]=time();file_put_contents($f,json_encode($a));return true;}
$a=$_GET['a']??'';
if($a=='pub'){header('Content-Type: text/javascript; charset=utf-8');header('Cache-Control: no-store');$d=readdb();echo 'window.IFCU_PUBLISHED='.json_encode($d?out(pub($d)):null,JSON_UNESCAPED_UNICODE).';';exit;}
if($a=='adminjs'){header('Content-Type: text/javascript; charset=utf-8');header('Cache-Control: no-store');if(!isadmin()){echo 'window.IFCU_ADMIN_DB=null;';exit;}$d=readdb();if($d){$au=auth();$d['auth']=['user'=>$au['user'],'defaultPw'=>!empty($au['defaultPw'])];$d['_loaded']=time();echo 'window.IFCU_ADMIN_DB='.json_encode(out($d),JSON_UNESCAPED_UNICODE).';';}else{$au=auth();echo 'window.IFCU_ADMIN_DB={"_fresh":true,"auth":'.json_encode(['user'=>$au['user'],'defaultPw'=>!empty($au['defaultPw'])]).',"_loaded":'.time().'};';}exit;}
$in=json_decode(file_get_contents('php://input'),true)?:[];
if($a=='login'){if(!limit('login',5,60))js(['ok'=>false,'msg'=>'Too many attempts. Try again in a minute.'],429);$au=auth();if(($in['user']??'')===$au['user']&&password_verify($in['pass']??'',$au['hash'])){session_regenerate_id(true);$_SESSION['adm']=1;js(['ok'=>true]);}js(['ok'=>false,'msg'=>'Wrong username or password.']);}
if($a=='logout'){session_destroy();js(['ok'=>true]);}
if($a=='adb'){if(!isadmin())js(['err'=>'auth'],401);$d=readdb();if(!$d)js(['fresh'=>true]);$au=auth();$d['auth']=['user'=>$au['user'],'defaultPw'=>!empty($au['defaultPw'])];$d['_loaded']=time();js(out($d));}
if($a=='save'){if(!isadmin())js(['err'=>'auth'],401);$n=inn($in);$old=readdb()?:[];$loaded=$n['_loaded']??0;unset($n['auth']);
 foreach(['comments','messages'] as $k){$n[$k]=$n[$k]??[];$srv=array_filter($old[$k]??[],fn($x)=>($x['_ts']??0)>$loaded);$ids=array_column($n[$k]??[],'id');foreach($srv as $x)if(!in_array($x['id'],$ids))array_unshift($n[$k],$x);}
 $n['analytics']=$old['analytics']??($n['analytics']??['visits'=>new stdClass]);
 $ov=[];foreach($old['articles']??[] as $x)$ov[$x['id']]=$x['views']??0;foreach($n['articles'] as &$x)if(isset($ov[$x['id']]))$x['views']=max($ov[$x['id']],0);unset($x);
 unset($n['_loaded'],$n['_fresh']);writedb($n);js(['ok'=>true,'t'=>time()]);}
if($a=='pw'){if(!isadmin())js(['err'=>'auth'],401);$au=auth();if(!password_verify($in['old']??'',$au['hash']))js(['ok'=>false,'msg'=>'Current password is wrong']);$u=trim($in['user']??'');if(!$u)js(['ok'=>false,'msg'=>'Username cannot be empty']);$au['user']=$u;if(!empty($in['new'])){if(strlen($in['new'])<8)js(['ok'=>false,'msg'=>'New password must be at least 8 characters']);$au['hash']=password_hash($in['new'],PASSWORD_DEFAULT);$au['defaultPw']=false;}file_put_contents(AU,json_encode($au),LOCK_EX);js(['ok'=>true,'user'=>$u,'defaultPw'=>!empty($au['defaultPw'])]);}
if($a=='upload'){if(!isadmin())js(['err'=>'auth'],401);if(!preg_match('#^data:(image/(jpeg|png|gif|webp|svg\+xml));base64,(.+)$#s',$in['data']??'',$m))js(['ok'=>false,'msg'=>'Unsupported image'],400);$raw=base64_decode($m[3]);if(!$raw||strlen($raw)>8*1024*1024)js(['ok'=>false,'msg'=>'Too large'],400);$ext=['image/jpeg'=>'jpg','image/png'=>'png','image/gif'=>'gif','image/webp'=>'webp','image/svg+xml'=>'svg'][$m[1]];if($ext=='svg'&&preg_match('/<script|\son\w+\s*=|javascript:|<foreignObject/i',$raw))js(['ok'=>false,'msg'=>'Unsafe SVG'],400);$n=uniqid('u').'.'.$ext;if(!is_dir(__DIR__.'/uploads'))mkdir(__DIR__.'/uploads',0775);file_put_contents(__DIR__.'/uploads/'.$n,$raw);js(['ok'=>true,'src'=>'uploads/'.$n]);}
/* ---- visitor actions (public) ---- */
$db=readdb();if(!$db&&in_array($a,['visit','view','comment','message']))js(['ok'=>true]);
$cl=fn($s,$n)=>mb_substr(trim(strip_tags((string)$s)),0,$n);
if($a=='visit'){$d=date('Y-m-d');$db['analytics']['visits'][$d]=($db['analytics']['visits'][$d]??0)+1;writedb($db);js(['ok'=>true]);}
if($a=='view'){foreach($db['articles'] as &$x)if($x['id']===($in['id']??'')&&($x['status']??'')==='published')$x['views']=($x['views']??0)+1;writedb($db);js(['ok'=>true]);}
if($a=='comment'){if(!limit('c',6,3600)||!empty($in['hp']))js(['ok'=>false],429);$t=$cl($in['text']??'',2000);if(!$t)js(['ok'=>false]);array_unshift($db['comments'],['id'=>'c-'.uniqid(),'articleId'=>$cl($in['articleId']??'',80),'name'=>$cl($in['name']??'Guest',80)?:'Guest','email'=>$cl($in['email']??'',120),'text'=>$t,'date'=>date('c'),'status'=>'pending','_ts'=>time()]);writedb($db);js(['ok'=>true]);}
if($a=='message'){if(!limit('m',6,3600)||!empty($in['hp']))js(['ok'=>false],429);$t=$cl($in['text']??'',3000);if(!$t)js(['ok'=>false]);array_unshift($db['messages'],['id'=>'m-'.uniqid(),'type'=>$cl($in['type']??'Message',120),'name'=>$cl($in['name']??'',120),'contact'=>$cl($in['contact']??'',160),'text'=>$t,'date'=>date('c'),'read'=>false,'_ts'=>time()]);writedb($db);js(['ok'=>true]);}
js(['err'=>'unknown'],404);
