

**BUG Author: [Ravi Sharma]**

**Product Information:**

- Vendor Homepage: (https://phpgurukul.com/news-portal-using-python-django-and-mysql/)
- Affected Version: [<= v1.0]
- BUG Author: Ravi Sharma

**Vulnerability Details**

- Type: Broken Access Control / Authorization Bypass in News Management System
- Affected URL: http://127.0.0.1:8000/AdminProfile, http://127.0.0.1:8000/AddSubadmin, http://127.0.0.1:8000/ManageSubadmin
- Vulnerable Parameter:  /newsportal/onps/adminviews.py, /newsportal/onps/views.py - Profile Pic

**Vulnerable Files:**

- File Name: /newsportal/
- Path: /newsportal/onps/adminviews.py, /newsportal/onps/views.py

**Vulnerability Type**

- Broken Access Control / Authorization Bypass CWE: CWE-284, CWE-639, CWE-862
- Severity Level: 8.7 (HIGH)

**Root Cause:**

The vulnerability exists because the ADD_SUBADMIN function only uses Django's @login_required decorator, which verifies authentication but not authorization:


```
# VULNERABLE CODE from adminviews.py (Lines 18-52)

@login_required(login_url = '/')  #  Only checks authentication, NOT authorization
def ADD_SUBADMIN(request):
    if request.method == "POST":
        pic = request.FILES.get('profile_pic')
        first_name = request.POST.get('first_name')
        last_name = request.POST.get('last_name')
        username = request.POST.get('username')
        email = request.POST.get('email')
        password = request.POST.get('password')

        # NO CHECK FOR USER TYPE/ROLE
        # NO CHECK IF request.user.user_type == 1 (Admin)
        
        if CustomUser.objects.filter(email=email).exists():
            messages.warning(request,'Email already exist')
            return redirect('add_subadmin')
        if CustomUser.objects.filter(username=username).exists():
            messages.warning(request,'Username already exist')
            return redirect('add_subadmin')
        else:
            user = CustomUser(
               first_name=first_name,
               last_name=last_name,
               username=username,
               email=email,
               user_type=2,  # Creates Subadmin
               profile_pic = pic,
            )
            user.set_password(password)
            user.save()            
                       
            messages.success(request,'Sub admin added Successfully')
            return redirect('add_subadmin')
    
    return render(request,'admin/add-subadmin.html')
```

**Security Failures:**

- Subadmin users can access the /AddSubadmin URL directly despite it being hidden from their UI
- The endpoint only uses @login_required decorator without checking user_type
- Subadmins can create new subadmin accounts with equal privileges
- Newly created subadmins appear in the Admin panel's user management interface
- No server-side validation prevents unauthorized account creation

**Impact:**

Subadmins gain admin-level capability for user creation. This vulnerability allows an authorization bypass in which sub-admin users can create accounts with full administrative privileges. By exploiting this flaw, a lower-privileged user can perform a privilege escalation and gain capabilities equivalent to a legitimate administrator. An attacker can leverage this access to create persistent backdoor accounts, enabling long-term unauthorized control over the affected system. Because the maliciously created accounts are displayed within the legitimate administrator interface, the compromise may go unnoticed, increasing the risk of data exposure, system manipulation, and complete administrative takeover.

**Vulnerability Details:**
-------------------------------------------------------------------------------------------------------------------------------------

**Description:**

The Django News Management Application contains a critical Broken Access Control vulnerability that allows Subadmin users (user_type=2) to bypass authorization controls and create new Subadmin accounts, despite this functionality being intentionally hidden from their user interface. The vulnerability exists because the application only implements client-side access control through UI restrictions, while the server-side endpoint lacks proper role-based authorization checks.

An authenticated Subadmin can directly access the /AddSubadmin URL endpoint (discovered from Admin interface or through reconnaissance) and successfully create new Subadmin accounts, effectively escalating their privileges and potentially creating backdoor accounts for persistent access.

The vulnerability exists following path:
http://127.0.0.1:8000/AddSubadmin


**Vulnerable Code Example:**

/News-Portal-Python-Django-Project/newsportal/onps/adminviews.py

<img width="809" height="472" alt="Screenshot 2026-01-12 at 18 34 35" src="https://github.com/user-attachments/assets/6401fa9e-291d-43d9-af36-2bb0f97576f1" />


**Step-by-Step Reproduction:**

1. Login as Admin
2. Navigate to: http://127.0.0.1:8000/AddSubadmin
3. Copy /AddSubadmin path
4. Now login with subadmin account on different browser
5. Paste the /AddSubadmin path in subadmin account
6. Fill the form with new subadmin details
7. Submit the form
8. Success message appears: "Sub admin added Successfully"
9. Verify Exploitation: Login with Admin and Navigate to Admin panel → Manage Subadmin
10. Newly created subadmin account is visible and functional
11. Created by subadmin, not admin

**Screenshots**
[Attach screenshots showing:]

<img width="1531" height="893" alt="Screenshot 2026-01-12 at 17 46 17" src="https://github.com/user-attachments/assets/96d22e3f-db7c-4c6e-bc38-cb9f393031f8" />

<img width="1628" height="964" alt="Screenshot 2026-01-12 at 17 50 24" src="https://github.com/user-attachments/assets/fab5ff32-61ea-4898-bc20-8c0fdcfff23a" />

<img width="1637" height="955" alt="Screenshot 2026-01-12 at 17 53 31" src="https://github.com/user-attachments/assets/7e738116-8bd1-4696-ad26-5a0f4d351f80" />

<img width="1370" height="904" alt="Screenshot 2026-01-12 at 17 53 48" src="https://github.com/user-attachments/assets/02b0ab8e-12aa-46f8-931a-df7745865ff6" />

<img width="1536" height="818" alt="Screenshot 2026-01-12 at 17 54 08" src="https://github.com/user-attachments/assets/10769f3c-ed59-466f-8169-43c16ee22723" />


**Impact Assessment:**

The Broken Access Control, allowing an attacker to:
- Subadmins gain admin-level capability for user creation
- Lower-privilege users create equal-privilege accounts
- Persistent unauthorized access through created accounts
- Unauthorized accounts appear in legitimate admin interface

**Affected Components:**

- Admin functionality
- SubAdmin Dashboard functionality
- SubAdmin Profile add functionality
- SubAdmin Category functionality
- SubAdmin SubCategory functionality
- SubAdmin Posts (News) functionality
- SubAdmin Comments functionality
- SubAdmin Website Setting functionality

**Remediation Recommendations:**

**Immediate Fix**

1. Enforce Role-Based Access Control (RBAC)
- Ensure that only authorized administrator roles are permitted to create or modify user accounts with administrative privileges. Sub-admin and limited roles must be explicitly restricted.

2. Server-Side Authorization Validation
- Do not rely solely on client-side controls. All privilege checks for account creation and role assignment should be validated on the server side.

3. Review Existing Accounts
- Conduct a security audit to identify and remove any unauthorized or suspicious accounts that may have been created through this vulnerability.

4. Conduct security code review

# Secure Code Example:
1. Add Authorization Check to Function
```
#adminviews.py - SECURE VERSION

from django.contrib.auth.decorators import login_required, user_passes_test
from django.http import HttpResponseForbidden

def is_admin(user):
    """Check if user is Admin (user_type=1)"""
    return user.is_authenticated and user.user_type == '1'

@login_required(login_url='/')
@user_passes_test(is_admin, login_url='/dashboard')  # Authorization check added
def ADD_SUBADMIN(request):
    # Now only Admins can access this function
    if request.method == "POST":
        pic = request.FILES.get('profile_pic')
        first_name = request.POST.get('first_name')
        last_name = request.POST.get('last_name')
        username = request.POST.get('username')
        email = request.POST.get('email')
        password = request.POST.get('password')

        if CustomUser.objects.filter(email=email).exists():
            messages.warning(request,'Email already exist')
            return redirect('add_subadmin')
        if CustomUser.objects.filter(username=username).exists():
            messages.warning(request,'Username already exist')
            return redirect('add_subadmin')
        else:
            user = CustomUser(
               first_name=first_name,
               last_name=last_name,
               username=username,
               email=email,
               user_type=2,
               profile_pic = pic,
            )
            user.set_password(password)
            user.save()            
                       
            messages.success(request,'Sub admin added Successfully')
            return redirect('add_subadmin')
    
    return render(request,'admin/add-subadmin.html')
```

**#2. Manual Authorization Check Inside Function:**

```
@login_required(login_url='/')
def ADD_SUBADMIN(request):
    # Explicit authorization check at function start
    if request.user.user_type != '1':
        messages.error(request, "Unauthorized: Only Admins can add Subadmins")
        return HttpResponseForbidden("You don't have permission to access this page")
    
    # Rest of the function...
    if request.method == "POST":
        # ... existing code ...
```

**References**

- OWASP Access Control Cheat Sheet: https://owasp.org/Top10/2021/A01_2021-Broken_Access_Control/
- CWE-639: https://cwe.mitre.org/data/definitions/639.html
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- CWE-862: https://cwe.mitre.org/data/definitions/862.html
