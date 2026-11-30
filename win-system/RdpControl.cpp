// Copyright (C) 2026 SecureVNC contributors.
//
//-------------------------------------------------------------------------
// This file is part of SecureVNC, based on TightVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
//-------------------------------------------------------------------------
//

#include "RdpControl.h"

#include <olectl.h>
#include <vector>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

// The Remote Desktop control (mstscax.dll), newest first. Its type library
// gives the names used here; the SDK has no header for it.
static const CLSID RDP_CLIENTS[] = {
  // MsRdpClient12NotSafeForScripting .. MsRdpClient7NotSafeForScripting
  { 0x3F859AA3, 0xC2D4, 0x4FAA, { 0xB0, 0xE4, 0xFD, 0x0C, 0x9C, 0x4E, 0x5E, 0x3A } },
  { 0x1DF7C823, 0xB2D4, 0x4B54, { 0x97, 0x5A, 0xF2, 0xAC, 0x5D, 0x7C, 0xF8, 0xB8 } },
  { 0xA0C63C30, 0xF08D, 0x4AB4, { 0x90, 0x7C, 0x34, 0x90, 0x5D, 0x77, 0x0C, 0x7D } },
  { 0x8B918B82, 0x7985, 0x4C24, { 0x89, 0xDF, 0xC3, 0x3A, 0xD2, 0xBB, 0xFB, 0xCD } },
  { 0xA3BC03A0, 0x041D, 0x42E3, { 0xAD, 0x22, 0x88, 0x2B, 0x78, 0x65, 0xC9, 0xC5 } },
  { 0x54D38BF7, 0xB1EF, 0x4479, { 0x96, 0x74, 0x1B, 0xD6, 0xEA, 0x46, 0x52, 0x58 } },
};
// IMsTscAxEvents.
static const IID DIID_RDP_EVENTS =
  { 0x336D5562, 0xEFA8, 0x482E, { 0x8C, 0xB3, 0xC5, 0xC0, 0xFC, 0x7A, 0x7D, 0xB6 } };
// IMsRdpClientNonScriptable3 (a vtable interface: set through the type library).
static const IID IID_RDP_NON_SCRIPTABLE3 =
  { 0xB3378D90, 0x0728, 0x45C7, { 0x8E, 0xD7, 0xB6, 0x15, 0x9F, 0xB9, 0x22, 0x19 } };

//
// IDispatch helpers (the control's properties and methods by name).
//

static HRESULT dispatchId(IDispatch *object, LPCOLESTR name, DISPID *id)
{
  LPOLESTR names[1] = { (LPOLESTR)name };
  return object->GetIDsOfNames(IID_NULL, names, 1, LOCALE_USER_DEFAULT, id);
}

static HRESULT putProperty(IDispatch *object, LPCOLESTR name, VARIANT *value)
{
  DISPID id;
  HRESULT hr = dispatchId(object, name, &id);
  if (FAILED(hr)) {
    return hr;
  }
  DISPID put = DISPID_PROPERTYPUT;
  DISPPARAMS params = { value, &put, 1, 1 };
  return object->Invoke(id, IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYPUT, &params,
                        0, 0, 0);
}

static HRESULT putLong(IDispatch *object, LPCOLESTR name, long value)
{
  VARIANT v;
  VariantInit(&v);
  v.vt = VT_I4;
  v.lVal = value;
  return putProperty(object, name, &v);
}

static HRESULT putBool(IDispatch *object, LPCOLESTR name, bool value)
{
  VARIANT v;
  VariantInit(&v);
  v.vt = VT_BOOL;
  v.boolVal = value ? VARIANT_TRUE : VARIANT_FALSE;
  return putProperty(object, name, &v);
}

static HRESULT putString(IDispatch *object, LPCOLESTR name, const WCHAR *value)
{
  VARIANT v;
  VariantInit(&v);
  v.vt = VT_BSTR;
  v.bstrVal = SysAllocString(value);
  HRESULT hr = putProperty(object, name, &v);
  VariantClear(&v);
  return hr;
}

static HRESULT getProperty(IDispatch *object, LPCOLESTR name, VARIANT *result)
{
  DISPID id;
  HRESULT hr = dispatchId(object, name, &id);
  if (FAILED(hr)) {
    return hr;
  }
  DISPPARAMS none = { 0, 0, 0, 0 };
  VariantInit(result);
  return object->Invoke(id, IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &none,
                        result, 0, 0);
}

// args in the order the method declares them.
static HRESULT callMethod(IDispatch *object, LPCOLESTR name, VARIANT *args, UINT count,
                          VARIANT *result)
{
  DISPID id;
  HRESULT hr = dispatchId(object, name, &id);
  if (FAILED(hr)) {
    return hr;
  }
  std::vector<VARIANT> reversed;
  for (UINT i = 0; i < count; i++) {
    reversed.push_back(args[count - 1 - i]);
  }
  DISPPARAMS params = { count > 0 ? &reversed.front() : 0, 0, count, 0 };
  if (result != 0) {
    VariantInit(result);
  }
  return object->Invoke(id, IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &params, result,
                        0, 0);
}

// Sets a property of IMsRdpClientNonScriptable3, described in the control's
// type library (loaded from System32 only).
static HRESULT putNonScriptable(IUnknown *control, LPCOLESTR name, VARIANT *value)
{
  WCHAR path[MAX_PATH];
  UINT length = GetSystemDirectoryW(path, MAX_PATH);
  if (length == 0 || length > MAX_PATH - 20) {
    return E_FAIL;
  }
  wcscat_s(path, MAX_PATH, L"\\mstscax.dll");
  ITypeLib *library = 0;
  HRESULT hr = LoadTypeLibEx(path, REGKIND_NONE, &library);
  if (FAILED(hr)) {
    return hr;
  }
  ITypeInfo *info = 0;
  hr = library->GetTypeInfoOfGuid(IID_RDP_NON_SCRIPTABLE3, &info);
  library->Release();
  if (FAILED(hr)) {
    return hr;
  }
  IUnknown *object = 0;
  hr = control->QueryInterface(IID_RDP_NON_SCRIPTABLE3, (void **)&object);
  if (SUCCEEDED(hr)) {
    MEMBERID id;
    LPOLESTR names[1] = { (LPOLESTR)name };
    hr = info->GetIDsOfNames(names, 1, &id);
    if (SUCCEEDED(hr)) {
      DISPID put = DISPID_PROPERTYPUT;
      DISPPARAMS params = { value, &put, 1, 1 };
      hr = info->Invoke(object, id, DISPATCH_PROPERTYPUT, &params, 0, 0, 0);
    }
    object->Release();
  }
  info->Release();
  return hr;
}

//
// The OLE container for the control: the minimum an in-place active
// control needs from its site and frame.
//
class RdpControlSite : public IOleClientSite, public IOleInPlaceSite, public IOleInPlaceFrame
{
public:
  RdpControlSite(HWND hwnd) : m_refs(1), m_hwnd(hwnd) {}

  // IUnknown
  STDMETHODIMP QueryInterface(REFIID riid, void **object)
  {
    if (riid == IID_IUnknown || riid == IID_IOleClientSite) {
      *object = static_cast<IOleClientSite *>(this);
    } else if (riid == IID_IOleWindow || riid == IID_IOleInPlaceSite) {
      *object = static_cast<IOleInPlaceSite *>(this);
    } else if (riid == IID_IOleInPlaceUIWindow || riid == IID_IOleInPlaceFrame) {
      *object = static_cast<IOleInPlaceFrame *>(this);
    } else {
      *object = 0;
      return E_NOINTERFACE;
    }
    AddRef();
    return S_OK;
  }
  STDMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&m_refs); }
  STDMETHODIMP_(ULONG) Release()
  {
    ULONG refs = InterlockedDecrement(&m_refs);
    if (refs == 0) {
      delete this;
    }
    return refs;
  }

  // IOleClientSite
  STDMETHODIMP SaveObject() { return E_NOTIMPL; }
  STDMETHODIMP GetMoniker(DWORD, DWORD, IMoniker **moniker) { *moniker = 0; return E_NOTIMPL; }
  STDMETHODIMP GetContainer(IOleContainer **container) { *container = 0; return E_NOINTERFACE; }
  STDMETHODIMP ShowObject() { return S_OK; }
  STDMETHODIMP OnShowWindow(BOOL) { return S_OK; }
  STDMETHODIMP RequestNewObjectLayout() { return E_NOTIMPL; }

  // IOleWindow
  STDMETHODIMP GetWindow(HWND *hwnd) { *hwnd = m_hwnd; return S_OK; }
  STDMETHODIMP ContextSensitiveHelp(BOOL) { return E_NOTIMPL; }

  // IOleInPlaceSite
  STDMETHODIMP CanInPlaceActivate() { return S_OK; }
  STDMETHODIMP OnInPlaceActivate() { return S_OK; }
  STDMETHODIMP OnUIActivate() { return S_OK; }
  STDMETHODIMP GetWindowContext(IOleInPlaceFrame **frame, IOleInPlaceUIWindow **document,
                                LPRECT position, LPRECT clip, LPOLEINPLACEFRAMEINFO info)
  {
    *frame = static_cast<IOleInPlaceFrame *>(this);
    AddRef();
    *document = 0;
    GetClientRect(m_hwnd, position);
    GetClientRect(m_hwnd, clip);
    info->fMDIApp = FALSE;
    info->hwndFrame = m_hwnd;
    info->haccel = 0;
    info->cAccelEntries = 0;
    return S_OK;
  }
  STDMETHODIMP Scroll(SIZE) { return E_NOTIMPL; }
  STDMETHODIMP OnUIDeactivate(BOOL) { return S_OK; }
  STDMETHODIMP OnInPlaceDeactivate() { return S_OK; }
  STDMETHODIMP DiscardUndoState() { return E_NOTIMPL; }
  STDMETHODIMP DeactivateAndUndo() { return E_NOTIMPL; }
  STDMETHODIMP OnPosRectChange(LPCRECT) { return S_OK; }

  // IOleInPlaceUIWindow
  STDMETHODIMP GetBorder(LPRECT) { return INPLACE_E_NOTOOLSPACE; }
  STDMETHODIMP RequestBorderSpace(LPCBORDERWIDTHS) { return INPLACE_E_NOTOOLSPACE; }
  STDMETHODIMP SetBorderSpace(LPCBORDERWIDTHS) { return S_OK; }
  STDMETHODIMP SetActiveObject(IOleInPlaceActiveObject *, LPCOLESTR) { return S_OK; }

  // IOleInPlaceFrame
  STDMETHODIMP InsertMenus(HMENU, LPOLEMENUGROUPWIDTHS) { return E_NOTIMPL; }
  STDMETHODIMP SetMenu(HMENU, HOLEMENU, HWND) { return S_OK; }
  STDMETHODIMP RemoveMenus(HMENU) { return E_NOTIMPL; }
  STDMETHODIMP SetStatusText(LPCOLESTR) { return S_OK; }
  STDMETHODIMP EnableModeless(BOOL) { return S_OK; }
  STDMETHODIMP TranslateAccelerator(LPMSG, WORD) { return S_FALSE; }

private:
  virtual ~RdpControlSite() {}
  LONG m_refs;
  HWND m_hwnd;
};

//
// Receives the control's events (IMsTscAxEvents).
//
class RdpEventSink : public IDispatch
{
public:
  RdpEventSink(RdpControlListener *owner) : m_refs(1), m_owner(owner) {}
  void detach() { m_owner = 0; }

  STDMETHODIMP QueryInterface(REFIID riid, void **object)
  {
    if (riid == IID_IUnknown || riid == IID_IDispatch || riid == DIID_RDP_EVENTS) {
      *object = static_cast<IDispatch *>(this);
      AddRef();
      return S_OK;
    }
    *object = 0;
    return E_NOINTERFACE;
  }
  STDMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&m_refs); }
  STDMETHODIMP_(ULONG) Release()
  {
    ULONG refs = InterlockedDecrement(&m_refs);
    if (refs == 0) {
      delete this;
    }
    return refs;
  }
  STDMETHODIMP GetTypeInfoCount(UINT *count) { *count = 0; return S_OK; }
  STDMETHODIMP GetTypeInfo(UINT, LCID, ITypeInfo **info) { *info = 0; return E_NOTIMPL; }
  STDMETHODIMP GetIDsOfNames(REFIID, LPOLESTR *, UINT, LCID, DISPID *) { return E_NOTIMPL; }
  STDMETHODIMP Invoke(DISPID id, REFIID, LCID, WORD, DISPPARAMS *params, VARIANT *,
                      EXCEPINFO *, UINT *)
  {
    if (m_owner != 0) {
      m_owner->onRdpEvent(id, params);
    }
    return S_OK;
  }

private:
  virtual ~RdpEventSink() {}
  LONG m_refs;
  RdpControlListener *m_owner;
};

RdpControl::RdpControl()
: m_window(0),
  m_site(0),
  m_sink(0),
  m_oleObject(0),
  m_control(0),
  m_connectionPoint(0),
  m_adviseCookie(0)
{
}

RdpControl::~RdpControl()
{
  release();
}

bool RdpControl::create(HWND window, RdpControlListener *listener)
{
  m_window = window;
  m_site = new RdpControlSite(window);
  HRESULT hr = E_FAIL;
  for (size_t i = 0; i < sizeof(RDP_CLIENTS) / sizeof(RDP_CLIENTS[0]) && FAILED(hr); i++) {
    hr = CoCreateInstance(RDP_CLIENTS[i], 0, CLSCTX_INPROC_SERVER, IID_IOleObject,
                          (void **)&m_oleObject);
  }
  if (FAILED(hr)) {
    m_oleObject = 0;
    release();
    return false;
  }
  m_oleObject->SetClientSite(m_site);
  IPersistStreamInit *persist = 0;
  if (SUCCEEDED(m_oleObject->QueryInterface(IID_IPersistStreamInit, (void **)&persist))) {
    persist->InitNew();
    persist->Release();
  }
  RECT rect;
  GetClientRect(window, &rect);
  hr = m_oleObject->DoVerb(OLEIVERB_INPLACEACTIVATE, 0, m_site, 0, window, &rect);
  if (FAILED(hr) ||
      FAILED(m_oleObject->QueryInterface(IID_IDispatch, (void **)&m_control))) {
    m_control = 0;
    release();
    return false;
  }

  IConnectionPointContainer *container = 0;
  if (SUCCEEDED(m_oleObject->QueryInterface(IID_IConnectionPointContainer,
                                            (void **)&container))) {
    if (SUCCEEDED(container->FindConnectionPoint(DIID_RDP_EVENTS, &m_connectionPoint))) {
      m_sink = new RdpEventSink(listener);
      if (FAILED(m_connectionPoint->Advise(m_sink, &m_adviseCookie))) {
        m_adviseCookie = 0;
      }
    }
    container->Release();
  }
  if (m_adviseCookie == 0) {
    release();
    return false;
  }
  return true;
}

void RdpControl::release()
{
  if (m_connectionPoint != 0) {
    if (m_adviseCookie != 0) {
      m_connectionPoint->Unadvise(m_adviseCookie);
      m_adviseCookie = 0;
    }
    m_connectionPoint->Release();
    m_connectionPoint = 0;
  }
  if (m_sink != 0) {
    m_sink->detach();
    m_sink->Release();
    m_sink = 0;
  }
  if (m_control != 0) {
    m_control->Release();
    m_control = 0;
  }
  if (m_oleObject != 0) {
    m_oleObject->Close(OLECLOSE_NOSAVE);
    m_oleObject->SetClientSite(0);
    m_oleObject->Release();
    m_oleObject = 0;
  }
  if (m_site != 0) {
    m_site->Release();
    m_site = 0;
  }
}

void RdpControl::resize()
{
  if (m_oleObject == 0) {
    return;
  }
  IOleInPlaceObject *inPlace = 0;
  if (SUCCEEDED(m_oleObject->QueryInterface(IID_IOleInPlaceObject, (void **)&inPlace))) {
    RECT rect;
    GetClientRect(m_window, &rect);
    inPlace->SetObjectRects(&rect, &rect);
    inPlace->Release();
  }
}

void RdpControl::focus()
{
  if (m_oleObject == 0) {
    return;
  }
  IOleInPlaceObject *inPlace = 0;
  if (SUCCEEDED(m_oleObject->QueryInterface(IID_IOleInPlaceObject, (void **)&inPlace))) {
    HWND child = 0;
    if (SUCCEEDED(inPlace->GetWindow(&child)) && child != 0) {
      SetFocus(child);
    }
    inPlace->Release();
  }
}

HRESULT RdpControl::connect(unsigned short port, long width, long height, const TCHAR *user,
                            const TCHAR *password)
{
  if (m_control == 0) {
    return E_UNEXPECTED;
  }
  putString(m_control, L"Server", L"127.0.0.2");
  putLong(m_control, L"DesktopWidth", width);
  putLong(m_control, L"DesktopHeight", height);

  // The newest advanced settings object the control has.
  static const LPCOLESTR SETTINGS[] = {
    L"AdvancedSettings9", L"AdvancedSettings8", L"AdvancedSettings7", L"AdvancedSettings6",
    L"AdvancedSettings5", L"AdvancedSettings4", L"AdvancedSettings2"
  };
  IDispatch *settings = 0;
  for (size_t i = 0; i < sizeof(SETTINGS) / sizeof(SETTINGS[0]) && settings == 0; i++) {
    VARIANT value;
    if (SUCCEEDED(getProperty(m_control, SETTINGS[i], &value)) &&
        value.vt == VT_DISPATCH && value.pdispVal != 0) {
      settings = value.pdispVal;
      settings->AddRef();
    }
    VariantClear(&value);
  }
  if (settings == 0) {
    return E_NOINTERFACE;
  }
  HRESULT hr = putLong(settings, L"RDPPort", port);
  // SecureVNC has already checked the server (its pinned certificate);
  // the Remote Desktop certificate names the server, not 127.0.0.2.
  putLong(settings, L"AuthenticationLevel", 0);
  putBool(settings, L"SmartSizing", true);
  putBool(settings, L"EnableAutoReconnect", false);
  // Nothing of the computer running the client goes into the session.
  putBool(settings, L"RedirectDrives", false);
  putBool(settings, L"RedirectPrinters", false);
  putBool(settings, L"RedirectPorts", false);
  putBool(settings, L"RedirectSmartCards", false);
  putBool(settings, L"RedirectClipboard", false);
  putBool(settings, L"RedirectDevices", false);
  putBool(settings, L"RedirectPOSDevices", false);
  // 1: sound plays in the session, where SecureVNC can send it on.
  putLong(settings, L"AudioRedirectionMode", 1);
  settings->Release();
  if (FAILED(hr)) {
    return hr;
  }

  // Network Level Authentication; Windows asks for the credentials when
  // SecureVNC has none to pass on.
  VARIANT yes;
  VariantInit(&yes);
  yes.vt = VT_BOOL;
  yes.boolVal = VARIANT_TRUE;
  putNonScriptable(m_control, L"EnableCredSspSupport", &yes);
  VARIANT no;
  VariantInit(&no);
  no.vt = VT_BOOL;
  no.boolVal = VARIANT_FALSE;
  putNonScriptable(m_control, L"ShowRedirectionWarningDialog", &no);
  putNonScriptable(m_control, L"WarnAboutSendingCredentials", &no);
  putNonScriptable(m_control, L"WarnAboutClipboardRedirection", &no);
  putNonScriptable(m_control, L"RedirectDynamicDrives", &no);
  putNonScriptable(m_control, L"RedirectDynamicDevices", &no);
  if (user != 0 && user[0] != 0) {
    // "DOMAIN\user": the domain separately; "user@domain" as it is.
    const TCHAR *separator = _tcschr(user, _T('\\'));
    if (separator != 0) {
      std::vector<TCHAR> domainText(user, separator);
      domainText.push_back(0);
      putString(m_control, L"Domain", &domainText.front());
      putString(m_control, L"UserName", separator + 1);
    } else {
      putString(m_control, L"UserName", user);
    }
    if (password != 0) {
      VARIANT p;
      VariantInit(&p);
      p.vt = VT_BSTR;
      p.bstrVal = SysAllocString(password);
      putNonScriptable(m_control, L"ClearTextPassword", &p);
      if (p.bstrVal != 0) {
        SecureZeroMemory(p.bstrVal, SysStringByteLen(p.bstrVal));
      }
      VariantClear(&p);
    }
    putNonScriptable(m_control, L"PromptForCredentials", &no);
  } else {
    putNonScriptable(m_control, L"PromptForCredentials", &yes);
  }
  return callMethod(m_control, L"Connect", 0, 0, 0);
}

void RdpControl::disconnect()
{
  if (m_control != 0) {
    callMethod(m_control, L"Disconnect", 0, 0, 0);
  }
}

void RdpControl::describeDisconnect(long reason, StringStorage *text)
{
  text->setString(_T(""));
  if (m_control == 0) {
    return;
  }
  VARIANT extended;
  long extendedReason = 0;
  if (SUCCEEDED(getProperty(m_control, L"ExtendedDisconnectReason", &extended)) &&
      (extended.vt == VT_I4 || extended.vt == VT_INT)) {
    extendedReason = extended.lVal;
  }
  VariantClear(&extended);
  VARIANT args[2];
  VariantInit(&args[0]);
  VariantInit(&args[1]);
  args[0].vt = VT_UI4;
  args[0].ulVal = (ULONG)reason;
  args[1].vt = VT_UI4;
  args[1].ulVal = (ULONG)extendedReason;
  VARIANT description;
  if (SUCCEEDED(callMethod(m_control, L"GetErrorDescription", args, 2, &description)) &&
      description.vt == VT_BSTR && description.bstrVal != 0) {
    text->setString(description.bstrVal);
  }
  VariantClear(&description);
}

void RdpControl::allowClose(DISPPARAMS *params)
{
  if (params->cArgs > 0 && (params->rgvarg[0].vt & VT_BYREF) != 0 &&
      params->rgvarg[0].pboolVal != 0) {
    *params->rgvarg[0].pboolVal = VARIANT_TRUE;
  }
}
