// Modified Notifications.js
import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { FaBell, FaCheckCircle, FaExclamationTriangle } from 'react-icons/fa';
import '../styles/Notifications.css';

const Notifications = ({ notifications: propNotifications }) => {
    const [notifications, setNotifications] = useState([]);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        // If notifications are provided as props, use them
        if (propNotifications) {
            setNotifications(propNotifications.map(notif => ({
                ...notif,
                severity: notif.severity || 'normal' // Default severity if not provided
            })));
            setLoading(false);
            return;
        }

        // Otherwise fetch from API
        const fetchNotifications = async () => {
            try {
                setLoading(true);
                const response = await axios.get('http://localhost:5000/api/notifications');
                setNotifications(response.data);
                setLoading(false);
            } catch (error) {
                console.error('Error fetching notifications:', error);
                setLoading(false);
            }
        };

        fetchNotifications();

        // Refresh data every 10 seconds
        const interval = setInterval(fetchNotifications, 10000);
        return () => clearInterval(interval);
    }, [propNotifications]);

    return (
        <div className="notifications-container">
            {loading ? (
                <div className="loading-container">Loading notifications...</div>
            ) : notifications.length > 0 ? (
                <div className="notification-list">
                    {notifications.map((notification, index) => (
                        <div key={notification.id || index} className={`notification-card ${notification.severity || 'normal'}`}>
                            <div className="notification-header">
                                <span className="notification-icon">
                                    {(notification.severity === 'critical' || notification.severity === 'warning') ? 
                                        <FaExclamationTriangle /> : <FaCheckCircle />}
                                </span>
                                <span className="notification-time">
                                    {notification.timestamp instanceof Date ? 
                                        notification.timestamp.toLocaleString() : 
                                        new Date(notification.timestamp).toLocaleString()}
                                </span>
                            </div>
                            <div className="notification-message">{notification.message}</div>
                        </div>
                    ))}
                </div>
            ) : (
                <div className="no-notifications">
                    <p>No security alerts detected. Your network appears to be secure. ✅</p>
                </div>
            )}
        </div>
    );
};

export default Notifications;