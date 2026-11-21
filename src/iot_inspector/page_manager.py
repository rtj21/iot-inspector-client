"""
Constructs all the pages in a single module.

"""
import streamlit as st
import device_list_page
import device_detail_page
import device_grader_page
import privacy_labels_page
import settings_page
import overview_page
import functools
import os
import common
import hotspot_mode
import logging
from iot_inspector.background.device_id_api_thread import api_worker_thread
import libinspector.core
import libinspector.global_state
from libinspector import safe_loop
from event_detection import pipeline
from event_detection import model_selection


logger = logging.getLogger(__name__)

def get_page(title: str, material_icon: str, show_page_func):
    icon = f":material/{material_icon}:"
    url_path = title.lower().replace(' ', '_')

    def _show_page_func_wrapper():
        # Add the participant ID to every URL
        try:
            pid = st.session_state['pid']
        except KeyError:
            pass
        else:
            st.query_params['pid'] = pid

        initialize_page()
        st.markdown(f"## {icon} {title}")
        show_page_func()

    return st.Page(
        _show_page_func_wrapper,
        title=title,
        icon=icon,
        url_path=url_path,
    )


def initialize_page():
    # Set the page properties
    st.set_page_config(
        page_title="IoT Inspector",
        page_icon=":material/online_prediction:",
        layout="wide",  # Set the page layout to wide
        initial_sidebar_state="auto",
        menu_items={}
    )

    initialize_config()
    if common.show_warning():
        st.stop()

    # Hide the default Streamlit menu and footer
    hide_streamlit_style = """
            <style>
            #MainMenu {visibility: hidden;}
            footer {visibility: hidden;}
            </style>
            """
    st.markdown(hide_streamlit_style, unsafe_allow_html=True)
    start_inspector_once()


@functools.lru_cache(maxsize=1)
def initialize_config():
    """Initialize certain Config variables when starting IoT Inspector."""
    common.config_get("packet_count", 0)
    common.config_set("suppress_warning", False)
    common.config_set("labeling_in_progress", False)
    common.config_set("label_progress_data", {})
    common.config_set("api_message", "")
    common.config_set("last_labeled_category", "")
    common.config_set("last_labeled_device", "")
    common.config_set("last_labeled_label", "")
    common.config_set("consecutive_duplicate_count",0)
    common.config_set("last_label_end_time", 0)
    common.config_set("event_list", [])


def _packet_callback(pkt):
    """libinspector has one callback slot; fan out to both consumers."""
    device_detail_page.save_labeled_activity_packets(pkt)
    privacy_labels_page.record_dns_query(pkt)


@functools.lru_cache(maxsize=1)
def start_inspector_once():
    """Initialize the Inspector core only once."""
    with st.spinner("Starting Inspector Core Library..."):
        # Persist flows to disk (debug_mem_db.db in the CWD) so multi-day
        # captures and privacy_stats survive restarts. Env still overrides.
        os.environ.setdefault("USE_IN_MEMORY_DB", "0")
        hotspot_mode.enable()
        libinspector.core.start_threads()
        # libinspector commits every packet; the default journal fsyncs each one (~250 pkt/s),
        # so the processor falls minutes behind and stamps flows late. WAL: ~30k writes/s.
        db_conn, db_lock = libinspector.global_state.db_conn_and_lock
        with db_lock:
            db_conn.execute("PRAGMA journal_mode=WAL")
            db_conn.execute("PRAGMA synchronous=NORMAL")
        extra_threads = [
            safe_loop.SafeLoopThread(api_worker_thread, name="Device API Thread", sleep_time=15),
            safe_loop.SafeLoopThread(device_detail_page.label_thread, name="Device Label Thread", sleep_time=15),
            safe_loop.SafeLoopThread(privacy_labels_page.snapshot_all, name="Privacy Snapshot Thread",
                                     sleep_time=privacy_labels_page.SNAPSHOT_SECONDS),
            safe_loop.SafeLoopThread(privacy_labels_page.resolve_ptr_names, name="PTR Lookup Thread",
                                     sleep_time=60)
        ]
        with libinspector.global_state.global_state_lock:
            libinspector.global_state.custom_packet_callback_func = _packet_callback
            libinspector.global_state.active_threads.extend(extra_threads)
        if common.config_get("event_inference", False):
            # Download the models
            model_selection.download_models()
            extra_threads = [
                # Ingest packets and build bursts
                safe_loop.SafeLoopThread(pipeline.ingest_and_burst_worker, name="Packet/Burst Thread"),

                # Run burst feature extraction and event inference
                safe_loop.SafeLoopThread(pipeline.inference_worker, name="Event Inference Thread"),
            ]
            with libinspector.global_state.global_state_lock:
                libinspector.global_state.active_threads.extend(extra_threads)
        else:
            logger.warning("Event inference is disabled. To enable, toggle the setting in the Settings page and restart the app.")


device_list_page_obj = get_page(
    title='Device List',
    material_icon='list_alt',
    show_page_func=device_list_page.show
)

device_detail_page_obj = get_page(
    title='Device Details',
    material_icon='monitoring',
    show_page_func=device_detail_page.show
)

overview_page_obj = get_page(
    title='Overall Statistics',
    material_icon='dashboard',
    show_page_func=overview_page.show
)

settings_page_obj = get_page(
    title='Settings',
    material_icon='settings',
    show_page_func=settings_page.show
)

device_grader_page_obj = get_page(
    title='Device Grader',
    material_icon='security',
    show_page_func=device_grader_page.show
)

privacy_labels_page_obj = get_page(
    title='Privacy Labels',
    material_icon='label',
    show_page_func=privacy_labels_page.show
)