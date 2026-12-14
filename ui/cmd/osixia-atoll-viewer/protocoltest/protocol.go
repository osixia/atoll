// Package protocoltest exercises the viewer's actual native clipboard handlers
// against simulated SPICE signals, without a display or a running guest.
package protocoltest

/*
#cgo pkg-config: spice-client-gtk-3.0
#include <gtk/gtk.h>
#include <spice-client.h>
#include <spice/vd_agent.h>
#include <string.h>

static gboolean online=TRUE;
static int requests, notifications, releases, grabs;
static guint notified_type;
static guint8 notified[65536];
static gsize notified_size;
static guint64 result_id;
static int result_ok, result_size;
static guint8 result_text[65536];
static gboolean real_emission;
static void stop_signal(gpointer c,const char *name){if(real_emission)g_signal_stop_emission_by_name(c,name);}

static void mock_get(gpointer object, const char *name, gboolean *value, void *end){*value=online;}
static guint mock_idle(GSourceFunc func,gpointer data){func(data);return 1;}
static void mock_request(SpiceMainChannel*c,guint selection,guint32 type){requests++;}
static void mock_grab(SpiceMainChannel*c,guint selection,guint32*types,int ntypes){grabs++;}
static void mock_release(SpiceMainChannel*c,guint selection){releases++;}
static void mock_notify(SpiceMainChannel*c,guint selection,guint32 type,const guchar*text,size_t size){
    notifications++;notified_type=type;notified_size=size;
    if(text && size<=sizeof(notified))memcpy(notified,text,size);
}
void clipboardResult(unsigned long long id,void *text,int size,int ok){
    result_id=id;result_ok=ok;result_size=size;
    if(text && size>0 && size<=sizeof(result_text))memcpy(result_text,text,size);
}

#undef g_signal_connect
#define g_signal_connect(...) ((gulong)0)
#define g_signal_stop_emission_by_name stop_signal
#define g_object_get mock_get
#define g_object_set(...) ((void)0)
#define g_idle_add mock_idle
#define spice_main_channel_clipboard_selection_request mock_request
#define spice_main_channel_clipboard_selection_grab mock_grab
#define spice_main_channel_clipboard_selection_release mock_release
#define spice_main_channel_clipboard_selection_notify mock_notify
#include "../clipboard.c"

static void reset_test(void){
    wipe();current=0;reading=FALSE;offered=FALSE;poisoned=FALSE;online=TRUE;
    requests=notifications=releases=grabs=0;result_id=0;result_ok=result_size=0;
    atoll_clipboard_setup((SpiceMainChannel*)1);
}
static gboolean reached_default;
static gboolean default_request(SpiceMainChannel*c,guint selection,guint type,gpointer data){reached_default=TRUE;return FALSE;}
static gboolean default_grab(SpiceMainChannel*c,guint selection,gpointer types,guint ntypes,gpointer data){reached_default=TRUE;return FALSE;}
static const char *check_signal_isolation(void){
    // Use a real SpiceMainChannel and real GLib signal emission. Returning
    // TRUE alone does not stop these signals: their accumulator is NULL.
    SpiceSession *session=spice_session_new();
    SpiceChannel *channel=spice_channel_new(session,SPICE_CHANNEL_MAIN,0);
    g_signal_connect_data(channel,"main-clipboard-selection-request",G_CALLBACK(requested),NULL,NULL,0);
    g_signal_connect_data(channel,"main-clipboard-selection-request",G_CALLBACK(default_request),NULL,NULL,0);
    g_signal_connect_data(channel,"main-clipboard-selection-grab",G_CALLBACK(grabbed),NULL,NULL,0);
    g_signal_connect_data(channel,"main-clipboard-selection-grab",G_CALLBACK(default_grab),NULL,NULL,0);
    gboolean handled=FALSE;guint32 type=VD_AGENT_CLIPBOARD_UTF8_TEXT;
    real_emission=TRUE;reached_default=FALSE;
    g_signal_emit_by_name(channel,"main-clipboard-selection-request",0,type,&handled);
    gboolean request_safe=handled && !reached_default;
    reached_default=FALSE;
    g_signal_emit_by_name(channel,"main-clipboard-selection-grab",0,&type,1,&handled);
    gboolean grab_safe=handled && !reached_default;
    real_emission=FALSE;g_object_unref(session);
    if(!request_safe)return "default clipboard request handler was reached";
    if(!grab_safe)return "default clipboard grab handler was reached";
    return NULL;
}
#define CHECK(expr) if(!(expr))return #expr
static const char *run_protocol(void){
    reset_test();guint32 type=VD_AGENT_CLIPBOARD_UTF8_TEXT;
    grabbed(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,&type,1,NULL);
    CHECK(requests==0 && notifications==0);
    requested(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,type,NULL);
    CHECK(notified_type==VD_AGENT_CLIPBOARD_NONE && notified_size==0);
    atoll_clipboard_start(1,NULL,0,TRUE);
    CHECK(requests==1 && result_id==0);
    received(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,type,"hello",5,NULL);
    CHECK(result_id==1 && result_ok && result_size==5 && memcmp(result_text,"hello",5)==0);
    atoll_clipboard_start(2,"secret",6,FALSE);
    CHECK(result_id==2 && result_ok && grabs==1);
    requested(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_PRIMARY,type,NULL);
    CHECK(notified_type==VD_AGENT_CLIPBOARD_NONE && notified_size==0);
    requested(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,VD_AGENT_CLIPBOARD_IMAGE_PNG,NULL);
    CHECK(notified_type==VD_AGENT_CLIPBOARD_NONE && notified_size==0);
    requested(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,type,NULL);
    CHECK(notified_size==6 && memcmp(notified,"secret",6)==0);
    atoll_clipboard_start(3,"next",4,FALSE);
    atoll_clipboard_cancel(2);
    requested(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,type,NULL);
    CHECK(notified_size==4 && memcmp(notified,"next",4)==0);
    atoll_clipboard_cancel(3);
    requested(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,type,NULL);
    CHECK(notified_type==VD_AGENT_CLIPBOARD_NONE && notified_size==0 && contents==NULL);
    atoll_clipboard_start(4,"other",5,FALSE);
    grabbed(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,&type,1,NULL);
    CHECK(contents==NULL && current==0);
    atoll_clipboard_cancel(4);
    atoll_clipboard_start(5,NULL,0,TRUE);
    atoll_clipboard_cancel(5);
    CHECK(poisoned && current==0);
    received(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,type,"late",4,NULL);
    atoll_clipboard_start(6,NULL,0,TRUE);
    CHECK(result_id==6 && !result_ok && requests==2);
    reset_test();
    // The initial agent-down signal must not disable the first real copy.
    online=FALSE;agent_changed(clip_channel,NULL);CHECK(!poisoned);
    online=TRUE;grabbed(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,&type,1,NULL);
    atoll_clipboard_start(7,NULL,0,TRUE);
    received(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,type,"x",65537,NULL);
    CHECK(result_id==7 && !result_ok && result_size==0 && poisoned);
    reset_test();
    return check_signal_isolation();
}
*/
import "C"

func checkProtocol() string {
	if failure := C.run_protocol(); failure != nil {
		return C.GoString(failure)
	}
	return ""
}
