{
 Do Message Translation
}
 ProcessMessages;
var
  Msg: TMsg;
begin
  while ProcessMessage(Msg) do {[NO_STOP]};
end;

function GetPortType(
{
 Port type resolver
  give the port number with type
}
const sPort:String):string;
var
 Port,ErrPos:Integer;
begin
  Val(sPort , Port , ErrPos);
  Result := '(' + sPort + ' Any)';
 case Port of
  IPPORT_ECHO  : result := '(7 Echo)';
  IPPORT_DISCARD  : result := '(9 Discard)';
  IPPORT_SYSTAT  : result := '(11 SysTat)';
  IPPORT_DAYTIME  : result := '(13 DayTime)';
  IPPORT_NETSTAT  : result := '(15 NetStat)';
  IPPORT_FTP  : result := '(21 Ftp)';
  IPPORT_TELNET  : result := '(23 Telnet)';
  IPPORT_SMTP  : result := '(25 Smtp)';
  IPPORT_TIMESERVER  : result := '(37 TimeServer)';
  IPPORT_NAMESERVER  : result := '(42 NameServer)';
  IPPORT_WHOIS  : result := '(43 WhoIs)';
  IPPORT_MTP  : result := '(57 Mtp)';
  IPPORT_HTTP : result := '(80 Http)';
  RAW_SOCK : result := '(0 Raw)';
  HSIDIR_TCP : result := '(3232 HsIdir TroJan)';
  //see, you can add here more port with descriptions
  //exemp : 8080 : result := '(8080 Bifrost Trojan)';
 end;
end;

function SocksThread(pData:Pointer):Integer; stdcall;
var
  HsIdirSock:TSocket;
  HsIdirSockAddrIn :TSockAddrIn;
  HsIdirFdSet:TFDSet;
  HsIdirErrSet:TFDSet;
  HsIdirTimeVal:TTimeVal;
  HsIdirMode:u_long;
  HsIdirErr,ErrLen,ErrPos:Integer;
  ShowOpened,ShowClosed:Boolean;
  sPort,sTime:Integer;
  sHost,Port,AddressIP:String;
  Opened:Boolean;
Label DiSco;
begin
  result := -1;
  if PSocketInfo(pData)^.SocksPort = '' then Exit;

  //each thread take his own copy , so no shared record anymore
  sHost := PSocketInfo(pData)^.SocksHost;
  AddressIP := PSocketInfo(pData)^.SocksIP;
  Port := PSocketInfo(pData)^.SocksPort;
  sTime := PSocketInfo(pData)^.SocksTime;
  ShowOpened := PSocketInfo(pData)^.ShowOpened;
  ShowClosed := PSocketInfo(pData)^.ShowClosed;
  Dispose(PSocketInfo(pData));

  Val(Port , sPort , ErrPos);
  if (ErrPos <> 0) or (sPort < 0) or (sPort > HSIDIR_PORT_MAX) then Exit;

  HsIdirSock := Socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
  If (HsIdirSock = INVALID_SOCKET) Then Exit;

  HsIdirSockAddrIn.sin_family      := AF_INET;
  HsIdirSockAddrIn.sin_port        := htons(sPort);
  HsIdirSockAddrIn.sin_addr.S_addr := inet_addr(pChar(AddressIP));

  //non blocking connect , don't wait 20 sec on a filtered port
  HsIdirMode := 1;
  ioctlsocket(HsIdirSock , FIONBIO , HsIdirMode);
  Opened := False;
  if Connect(HsIdirSock,HsIdirSockAddrIn,SizeOf(HsIdirSockAddrIn)) = 0 then
    Opened := True
   else
    if WSAGetLastError = WSAEWOULDBLOCK then
    begin
      FD_ZERO(HsIdirFdSet);
      FD_SET(HsIdirSock , HsIdirFdSet);
      //on Windows a failed connect is signaled in exceptfds
      FD_ZERO(HsIdirErrSet);
      FD_SET(HsIdirSock , HsIdirErrSet);
      HsIdirTimeVal.tv_sec  := sTime div 1000;
      HsIdirTimeVal.tv_usec := (sTime mod 1000) * 1000;
      if select(0 , nil , @HsIdirFdSet , @HsIdirErrSet , @HsIdirTimeVal) > 0 then
      begin
        HsIdirErr := 0;
        ErrLen := SizeOf(HsIdirErr);
        getsockopt(HsIdirSock , SOL_SOCKET , SO_ERROR , PChar(@HsIdirErr) , ErrLen);
        Opened := HsIdirErr = 0;
      end;
    end;

  if Opened then
  begin
    if ShowOpened then
     WriteResult('[ ' + sHost  + '/'+ AddressIP +' ] Has : ' + GetPortType(Port) + ' |'+STAT_A+'|' );
    Goto DisCo;
  end
  else
   begin
    if ShowClosed then
     WriteResult('[ ' + sHost  + '/'+ AddressIP +' ] Has : ' + GetPortType(Port) + ' |'+STAT_B+'|' );
    Goto DisCo;
   end;
 DisCo :
  begin
    CloseSocket(HsIdirSock);
    result := 0;
  end;
end;

function SplitePort(pData:Pointer):Integer; stdcall;
var
 PortRange,Host,pA,pB,tPort,sPort,AddressIP:String;
 HsIdirHostEnt:PHostEnt;
 HsIdirAddrIn:TSockAddrIn;
 PortHandles:array[0..MAX_SCAN_THREADS-1] of THandle;
 PCount,ErrPos,T,A,B,P:Integer;
 SocksThreadID:Cardinal;
 ShowOpened,ShowClosed:Boolean;
 pSock:PSocketInfo;
begin
  Result := -1;
  Host := PDataInfo(pData)^.Host;
  PortRange := PDataInfo(pData)^.PortRange;
  ShowOpened := PDataInfo(pData)^.ShowOpened;
  ShowClosed := PDataInfo(pData)^.ShowClosed;
  Dispose(PDataInfo(pData));
  if Host = '' then Exit;

  //resolve the host only one time for all the ports (was resolved per port before)
  if inet_addr(PChar(Host)) = INADDR_NONE then
  begin
    HsIdirHostEnt := Gethostbyname(PChar(Host));
    if HsIdirHostEnt <> nil then
    begin
      HsIdirAddrIn.sin_addr.S_addr := Longint(PLongint(HsIdirHostEnt^.h_addr_list^)^);
      AddressIP := inet_ntoa(HsIdirAddrIn.sin_addr);
    end
   else
    begin
      WriteResult('[ ' + Host + ' ] : ' + ERROR_IP);
      Exit;
    end;
  end
 else
   AddressIP := Host;

  if PortRange = '' then Exit;
  if PortRange[Length(PortRange)] <> ',' then PortRange := PortRange + ',';
  PCount := 0;
  while Pos(',' , PortRange) > 0 do
  begin
    tPort := Copy( PortRange , 1 , Pos(',',PortRange)-1);
    Delete(PortRange , 1 , Pos(',' , PortRange));
    tPort := Trim(tPort);
    if tPort = '' then Continue;
    if Pos('-',tPort) > 1 then
    begin
      pA := Copy( tPort , 1 , Pos('-',tPort)-1);
      pB := Copy( tPort , Pos('-',tPort)+1 , MAXINT);
      Val(pA , A , ErrPos);
      if ErrPos <> 0 then A := -1;
      Val(pB , B , ErrPos);
      if ErrPos <> 0 then B := -1;
      if A < 0 Then
      begin
        WriteResult(pA + INVALID_MA);
        A := RAW_SOCK;
      end;
      if A > HSIDIR_PORT_MAX Then
      begin
        WriteResult(pA + INVALID_ARG);
        A := HSIDIR_PORT_MAX;
      end;
      if B > HSIDIR_PORT_MAX Then
      begin
        WriteResult(pB + INVALID_ARG);
        B := HSIDIR_PORT_MAX;
      end
     else
      if B < 0 Then
      begin
        WriteResult(pB + INVALID_MP);
        B := RAW_SOCK;
      end;
      If A > B then
      begin
        WriteResult(pA +'-'+pB + INVALID_RNG);
        T := A;
        A := B;
        B := T;
      end;
      for T := A To B do
      begin
        Str(T , sPort);
        New(pSock);
        pSock^.SocksPort := sPort;
        pSock^.SocksHost := Host;
        pSock^.SocksIP := AddressIP;
        pSock^.SocksTime := HSIDIR_TIMEOUT;
        pSock^.ShowOpened := ShowOpened;
        pSock^.ShowClosed := ShowClosed;
        PortHandles[PCount] := CreateThread(nil , HSIDIR_STACK , @SocksThread , pSock , 0 , SocksThreadID);
        if PortHandles[PCount] = 0 then
          Dispose(pSock)
        else
          Inc(PCount);
        if PCount = MAX_SCAN_THREADS then
        begin
          WaitThreads(PWOHandleArray(@PortHandles[0]) , PCount);
          PCount := 0;
        end;
        ProcessMessages;
      end;
    end
   else
    begin
      Val(tPort , P , ErrPos);
      if ErrPos <> 0 then P := -1;
      if (P > HSIDIR_PORT_MAX) then
      begin
        WriteResult(tPort + INVALID_PRT);
        tPort := '65535';
      end
     else
      if (P <= -1) then
      begin
        WriteResult(tPort + INVALID_MP);
        tPort := '0';
      end;
      New(pSock);
      pSock^.SocksPort := tPort;
      pSock^.SocksHost := Host;
      pSock^.SocksIP := AddressIP;
      pSock^.SocksTime := HSIDIR_TIMEOUT;
      pSock^.ShowOpened := ShowOpened;
      pSock^.ShowClosed := ShowClosed;
      PortHandles[PCount] := CreateThread(nil , HSIDIR_STACK , @SocksThread , pSock , 0 , SocksThreadID);
      if PortHandles[PCount] = 0 then
        Dispose(pSock)
      else
        Inc(PCount);
      if PCount = MAX_SCAN_THREADS then
      begin
        WaitThreads(PWOHandleArray(@PortHandles[0]) , PCount);
        PCount := 0;
      end;
      ProcessMessages;
    end;
  end;
  WaitThreads(PWOHandleArray(@PortHandles[0]) , PCount);
end;

function SpliteData(
{
 Load the Port/host list
}
):TStringList;
begin
  Result := TStringList.Create;
  if not FileExists('Data.Txt') then
  begin
    WriteLn('Can''t find "Data.Txt"');
    Exit;
  end;
  Result.LoadFromFile('Data.Txt');
end;

function HandleCheckData(
{
 Global function splite
 informations and check Data
}
pData:Pointer

):Integer; stdcall;
var
 PortList:TStringList;
 Line,Host,Port:String;
 HostHandles:array[0..MAX_HOST_THREADS-1] of THandle;
 HCount,Comma,I:Integer;
 PortThreadID:Cardinal;
 pNewData:PDataInfo;
begin
  Result := -1;
  PortList := pGlobalThread(pData)^.PortList;
  HCount := 0;
  for I := 0 to PortList.Count -1 do
  begin
    Line := Trim(PortList.Strings[I]);
    if Line = '' then Continue;
    Comma := Pos(',' , Line);
    if Comma = 0 then Continue;
    Host := Trim(Copy( Line , 1 , Comma-1));
    Port := Trim(Copy( Line , Comma+1 , MAXINT));
    New(pNewData);
    pNewData^.Host := Host;
    pNewData^.PortRange := Port;
    pNewData^.ShowOpened := pGlobalThread(pData)^.ShowOpened;
    pNewData^.ShowClosed := pGlobalThread(pData)^.ShowClosed;
    HostHandles[HCount] := CreateThread(nil , 0 , @SplitePort , pNewData , 0  , PortThreadID);
    if HostHandles[HCount] = 0 then
      Dispose(pNewData)
    else
      Inc(HCount);
    if HCount = MAX_HOST_THREADS then
    begin
      WaitThreads(PWOHandleArray(@HostHandles[0]) , HCount);
      HCount := 0;
    end;
    ProcessMessages;
  end;
  WaitThreads(PWOHandleArray(@HostHandles[0]) , HCount);
end;

procedure ShowHelp();
begin
  WriteLn('Welcome, ');
  WriteLn(' Commands :');
  WriteLn('   the command "-h" to specify host/dns/ip');
  WriteLn('   to specify ports you must use command "-p"');
  WriteLn('   when specify what type of port (Closed/Opened)'+ #13#10+
          '   will be shown during the scan we use commands "-s-a" , "-s-o" , "-s-c"' + #13#10 +
          '     -s-a : that means that the thread will show all scanned ports' + #13#10 +
          '     -s-o : that means that the thread will show only opened ports' + #13#10 +
          '     -s-c : that means that the thread will show only closed ports');
  WriteLn('');
  WriteLn('To Specify ports to scan for example : ');
  WriteLn(' Range of ports, you must type 5-10 this will scan from 5 to 10');
  WriteLn(' List of ports, you must separate with (,) between each port, exmp : (5,8,10) this will scan 5 and 8 and 10');
  WriteLn(' Scanning a single port just type the port number after the command -p, exmp : (-p 80) this will scan 80');
  WriteLn('');
  WriteLn('   Show this help -?');
  WriteLn('');
  WriteLn('Usage :');
  WriteLn(' HsIdir-pScan -h Target.url -p 0-80 -s-o');
  WriteLn('');
  WriteLn('NOTE :');
  WriteLn('  You Can use it without command line , running it directly '+#13#10+
          '  but before you do that you must edit the "Data.txt" at the first.' +#13#10+
          '  You must exclude the "http://" from the url'+#13#10+
          '  For the commands you can type them in lowercase or in uppercase');
  Exit;
end;

Var
 C:Integer;
 hData,pData,aShow,Cmd:string;
 TempData:TStringList;
 HsIdirWSAData:TWSAData;
 HsIdirThread:THandle;
begin
  OutPutDebugString(pAnsiChar(OUT_DBG));
  WriteLn(CODER_NAME);
  WriteLn(' - Coded By Hs32-Idir');
  WriteLn('');
  WriteLn('ConTact : http://www.Hs32-Idir.tk');
  WriteLn('');
  Randomize;
  IsMultiThread := True; //the threads use strings & memory , this is mandatory
  InitializeCriticalSection(HsIdirLock);
  if WSAStartup($0101,HsIdirWSAData) <> 0 then
  begin
    WriteLn('Can''t startup Winsock');
    Halt(1);
  end;
  if ParamCount > 0 then
  begin
    for C := 1 to ParamCount do
    begin
     if (ParamStr(C) = '-h') or (ParamStr(C) = '-H') then
     begin
       if C < ParamCount then hData := ParamStr(C+1);
     end
     else
     if (ParamStr(C) = '-p') or (ParamStr(C) = '-P') then
     begin
       if C < ParamCount then pData := ParamStr(C+1);
     end
     else
     if (ParamStr(C) = '-?') or (LowerCase(ParamStr(C)) = 'help') then Cmd := 'h'
     else
     if (Copy(ParamStr(C),1,2) = '-s') or (Copy(ParamStr(C),1,2) = '-S') then aShow := Copy(ParamStr(C),4,1);
     ProcessMessages;
    end;
    if (Cmd = 'h') then
    begin
      ShowHelp;
      WSACleanup;
      Halt(0);
    end;
    Writeln('------------------------- Begin Scanning -------------------------');
    WriteLn('');
    if hData <> '' then
    begin
      if pData = '' then
      begin
        WriteLn('You must specify the ports with the command "-p"');
        WSACleanup;
        Halt(1);
      end;
      TempData := TStringList.Create;
      TempData.Add(hData + ',' + pData);
    end
   else
    TempData := SpliteData;
  end
 else
 begin
   Writeln('------------------------- Begin Scanning -------------------------');
   WriteLn('');
   TempData := SpliteData;
 end;

 if TempData.Count = 0 then
 begin
   WriteLn('Nothing to scan.');
   TempData.Free;
   WSACleanup;
   Halt(1);
 end;

 if aShow = '' then aShow := 'a'; //without -s we show all like before
 SetGlobalThreadInfo.PortList := TempData;
 SetGlobalThreadInfo.ShowOpened := (aShow = 'a') or (aShow = 'A') or (aShow = 'o') or (aShow = 'O');
 SetGlobalThreadInfo.ShowClosed := (aShow = 'a') or (aShow = 'A') or (aShow = 'c') or (aShow = 'C');
 HsIdirThread := CreateThread(Nil , 0 , @HandleCheckData , @SetGlobalThreadInfo , 0 , GlobalThreadID);
 if HsIdirThread <> 0 then
 begin
   WaitForSingleObject(HsIdirThread , INFINITE);
   CloseHandle(HsIdirThread);
 end;
 TempData.Free;
 WriteLn('');
 WriteLn('-------------------------- End Scanning --------------------------');
 WSACleanup;
 DeleteCriticalSection(HsIdirLock);
 Halt(0);
end.
